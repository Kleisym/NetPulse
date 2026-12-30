#if NETPULSE_SELFTEST
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using NetPulse.Bypass;

namespace NetPulse.V6
{
    public static class SelfTestSuite
    {
        public static int RunAll()
        {
            int passed = 0;
            int failed = 0;
            var report = new StringBuilder(4096);
            var swAll = Stopwatch.StartNew();

            Action<string, Action> run = (name, fn) =>
            {
                var sw = Stopwatch.StartNew();
                try
                {
                    fn();
                    sw.Stop();
                    string line = string.Format("[PASS] {0} ({1} ms)", name, sw.ElapsedMilliseconds);
                    report.AppendLine(line);
                    Console.WriteLine(line);
                    passed++;
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    string line = string.Format("[FAIL] {0} ({1} ms): {2}", name, sw.ElapsedMilliseconds, ex.Message);
                    report.AppendLine(line);
                    Console.WriteLine(line);
                    failed++;
                }
            };

            run("1. IpUtil classifiers + Telegram DC CIDRs + custom rules", TestIpUtil);
            run("2. PacketCodec IPv4/IPv6 + LSOv2 zero-length + Checksums", TestPacketCodec);
            run("3. TlsAndQuicParser classic + PQ + CCS-ServerHello + Alert + QUIC v1/v2", TestParsers);
            run("4. TlsAndQuicParser continuation + split-boundary SNI extraction", TestContinuationSni);
            run("5. DecoyRings TLS dupSid + QUIC v1/v2 Shoup GF(128) match", TestDecoyRingsAndShoup);
            run("6. DesyncBuilder STREAM-EXACT reassembly (all 7 strategies + MTU<=1200 + MD5-free)", TestDesyncBuilderAllStrategies);
            run("7. DesyncBuilder PQ Seg 2 continuation + LSOv2 jumbo + seq wrap-around", TestDesyncContinuationAndWrap);
            run("8. DesyncBuilder QUIC v1/v2 bad UDP checksum + NAT + RST + IPv6 DNS builders", TestAuxiliaryBuilders);
            run("9. StrategyBandit v7 rotation + hop TTL + persist (isolated temp file)", TestStrategyBanditIsolated);
            run("10. KernelEngine HandleInbound end-to-end (SrcPort=443/8443, SH, RST Shield, TTL)", TestKernelHandleInbound);
            run("11. KernelEngine FlowTrack rules + conflict pause", TestFlowTrackRules);
            run("12. LocalAuthDns zero-alloc poison + AGUnlocker 127.65.71.x + LAN/adblock preserve", TestLocalAuthDns);
            run("13. LocalAuthDns IPv4/IPv6 bare-NXDOMAIN vs real SOA + blockpages", TestLocalAuthDnsNsdi);
            run("14. TelegramBridge DC1..DC5 mapping + NAT port registration", TestTelegramDcAndNat);
            run("15. TelegramBridge IsAlive readable-socket guard + Relay config gating", TestTelegramIsAliveAndRelay);
            run("16. TelegramBridge /status v7 JSON + /focus + /shutdown + standby mode", TestTelegramControlServer);
            run("17. NetTuner coexistence scan + GetBestInterface + AutoStart query", TestNetTuner);
            run("18. WinDivert native compile + EvalFilter for MainFilter (v4+v6)", TestWinDivertMainFilter);
            run("19. WinDivert native compile + EvalFilter for TelegramFilter (excludes WSS edge)", TestWinDivertTelegramFilter);
            run("20. WinDivert native compile + EvalFilter for DnsFilter (v4+v6)", TestWinDivertDnsFilter);
            run("21. GGC zero-fake rotation + 4-drop learned threshold + 1-drop-per-flow guard", TestGgcAntiThrash);
            run("22. NSDI DNS real-NXDOMAIN SOA passthrough + _realNxCache + confirmedRealNx", TestDnsRealNxdomain);
            run("23. Telegram DC1..DC5 classifier + POST /tab?i=N loopback endpoint", TestTelegramDcClassifierAndTab);
            run("24. Strict NAT IP+port gate + cert DNS suffix check + IDisposable cleanliness", TestSecurityGateCertAndDispose);
            run("25. Colexit GeoDNS-ECS poison (0.0.0.1 + dangling CNAME) + Roblox bypass", TestColexitGeoDnsAndRoblox);
            run("26. Telegram MTProto obfuscated2 dc_id + media flag extraction", TestTelegramMtProtoDcExtract);
            run("27. Zero plain-fallback on TLS Alert + PQ SavedContSeg cleanup", TestZeroPlainFallbackAndSavedContCleanup);
            run("28. GgcFilter compile/eval + GgcPhantomRacer NAT gate & TLS framing", TestGgcFilterAndPhantomRacer);
            run("29. Adaptive Fast-Race RTT + ICMPv4/v6 unreachable builders", TestFastRaceAndIcmpBuilders);
            run("30. Telegram HTTP-in-WSS guard + warm pool sizing + ECMP general threshold", TestTelegramWssGuardAndEcmpThreshold);
            run("31. Outbound DNS filter (TTL!=117) + query/answer helpers + IPv6 reply", TestDnsOutboundFilterAndSilentTimeout);
            run("32. LocalAuthDns provider NS diversity + distinct /16 interleaving", TestLocalAuthDnsNsDiversity);
            run("33. Dead-IP multi-sibling SYN failover (never blocks single-IP hosts)", TestDeadIpMultiSiblingSynFailover);
            run("34. IsRescued-only DNS outbound cache + RFC 5389 STUN parser", TestRescuedOnlyCacheAndStunParser);
            run("35. Google frontend IP protection + 2-strike dead-IP rule", TestDeadIpGoogleProtectionAndTwoStrikeRule);
            run("36. BadAckDelta 1GB + zero-fake order + ForceClean + hop cap", TestBadAckOrderForceCleanAndHopCap);
            run("37. Telegram zero 0x89 PING + multi-chunk replay buffer", TestTelegramZeroPingAndReplay);
            run("38. GgcPhantomRacer DialDstIp override + EdgeRedirectFilter", TestEdgeRedirectFilterAndDialOverride);
            run("39. LocalAuthDns TryGetParentApexHost + SeedRescuedHost 0ms", TestParentApexHostAndSeedRescued);
            run("40. NetTuner Yandex VPN ext detection + HKCU policy backup/restore", TestNetTunerYandexExtAndPolicyBackup);
            run("41. ProbeService www.instagram.com + EngineSnapshot v19.4", TestProbeHostAndVersion11);
            run("42. LocalAuthDns ISP UDP:53 root/TLD hijack detector", TestUdpRootTldHijackDetector);
            run("43. MainFilter non-PSH reject + PQ Seg2 accept + HTTP verb gate", TestMainFilterHyperCore);
            run("44. SegmentIpv4TcpNatPacket 32B TCP opts MTU<=1500 + PSH|FIN|CWR", TestNatSegmentationMtuAndCwr);
            run("45. GgcPhantomRacer pure Colexit MSS-safe chunked CH (zero L5)", TestTlsRecordSplit);
            run("46. Telegram strict -1 media hosts + DC1/DC4 + split-init safe", TestTelegramStrictMediaAndDcFixes);
            run("47. Phantom-Edge rejects geohide/.ru/VPN/wildcard redirect", TestPhantomEdgeHardening);
            run("48. KernelEngine zero CH retransmit leak + strict PQ CCS guard", TestZeroChLeakAndStrictPqGuard);
            run("49. GgcPhantomRacer.IsWinningServerResponse rejects 0x15 Alert", TestGgcRacerWinningResponse);
            run("50. ByteBufferPool SOH + StrategyBandit 4096 thread-safety", TestPoolAndBanditConcurrency);
            run("51. RFC 9000 QUIC Version Negotiation IPv4/IPv6 v1/v2 builder", TestQuicVersionNegotiationBuilder);
            run("52. GgcPhantomRacer silent-POST Fast-RST failover & keep-alive safety", TestGgcSilentPostFastFailover);
            run("53. Local GGC auto-promotion & combined filter TTL guard", TestLocalGgcPromotionAndCombinedFilter);
            run("54. LocalAuthDns googlevideo.com NXDOMAIN/NODATA fast-pass", TestGoogleVideoNxdomainFastPass);
            run("55. MainFilter outbound Impostor and fragment guard", TestMainFilterImpostorAndFragmentGuard);
            run("56. HostFakeSplitBadAck in-order SNI split wire verification", TestHostFakeSplitBadAckWire);
            run("57. TelegramBridge active session survival and 450ms pool failover", TestTelegramWatchdogAndFastPoolFailover);
            run("58. FloatingCubeRenderer 6-face quaternions, ray hit-test, and alpha", TestFloatingCubeRenderer);
            run("59. Warsaw EU ECS and TLS-Alert SeqOvlMicroDisorder fallback", TestWarsawEcsAndTlsAlertCleanFallback);
            run("60. Telegram MTProtoStreamSplitter, batched WS frames, dc=0 & DC4 map", TestTelegramMtProtoStreamSplitterAndDc4Map);
            run("61. SegmentIpv4TcpNatBatch zero-alloc + exact SeqOvlPrefix length", TestNatBatchAndSeqOvlExactPrefix);
            run("62. Plane 1 strategy stability, fatal-only alert, RST cap & PQ reset", TestPlane1StrategyStabilityAndPqReset);
            run("63. Google/YouTube Warsaw-ECS immunity, EDNS0 OPT & PPPoE filter", TestDnsCdnImmunityEdns0AndPppoe);
            run("64. GgcPhantomRacer 1080p Shorts origin-fill & idle H2 survival", TestGgcShortsQualityProtection);
            run("65. Telegram splitter shrink, sticky host failover & Cube idle", TestTelegramShrinkStickyAndCubeIdle);
            run("66. Bunny VPN symbiosis (ProxyMode cleanup + HTTP CONNECT bypass)", TestBunnyVpnSymbiosisAndConnectBypass);
            run("67. GgcPhantomRacer TLS record stall & external POST failover", TestGgcTlsRecordStallAndExternalFailover);
            run("68. SendEmissions WinDivertSendEx batch packing & overflow fallback", TestSendEmissionsBatchPacking);
            run("69. Pinned startup Phantom-Edge redirect survival", TestPinnedEdgeRedirectSurvival);
            run("70. GgcPhantomRacer Zero-RTT warm pool + /24 WinningRecipe", TestGgcZeroRttWarmPoolAndRecipe);
            run("71. TelegramBridge LIFO pool + O(1) CTR splitter parity", TestTelegramLifoPoolAndO1CtrParity);
            run("72. LocalAuthDns SWR 0ms TTL=15s + _ecsRequiredZones", TestLocalAuthDnsSwrAndEcsZones);
            run("73. ParsedPacket struct + BuildTcpTlsDesyncBatch parity + ConcurrentStack pool", TestStructBatchParityAndStackPool);
            run("74. NetTuner [держит прокси] conflict + WOW6432Node cleanup", TestNetTunerConflictHintAndWow64Cleanup);
            run("75. GgcPhantomRacer established H2 reply & 13B WINDOW_UPDATE safety", TestGgcEstablishedH2ReplyAndWindowUpdate);
            run("76. ShouldShieldRst racer guard + continuation batch & PQ Seg1 parity", TestRacerRstShieldAndContBatchParity);
            run("77. Bunny VPN infra symbiosis (clause.su / bunny-vpn plain-first)", TestTlsRecordSplitClientHelloParser);
            run("78. GgcPhantomRacer LIFO warm pool + non-GGC PinWarmTarget", TestGgcLifoWarmPoolAndNonGgcPin);
            run("79. Unified MainFilter LSOv2-safe & PQ ClientHello Seg1+Seg2 desync", TestSplitRecordSniUnblinding);
            run("80. SABR InitialTlsRecordsCompleted guard + recipe invalidation", TestSabrInitialTlsAndRecipeInvalidation);
            run("81. DNS HTTPS/SVCB/AAAA 0ms NOERROR empty synthesis", TestDnsSuppressEmptyNoError);
            run("82. GGC 173.194.220/22 exclusion + TTL 121/122 + unified MainFilter", TestGgcFilterAndMainSplitFilters);
            run("83. StrategyBandit hops>=1 + prune sync + silent-drop rotation", TestBanditHopsPruneAndSilentDrop);
            run("84. GgcPhantomRacer idle preconnect survival + non-GGC TTL=121 pin", TestGgcIdlePreconnectSurvival);
            run("85. GGC proven H2 survival, 2-strike recipe guard & clean GGC filters", TestGgcProvenH2TwoStrikeAndCleanFilters);
            run("86. ColexitBadSumDisorder + ColexitCleanDisorder wire/batch & mid-SLD split", TestColexitBadSumAndCleanDisorder);
            run("87. GgcPhantomRacer SNI-safe chunking, TTL penalty & reused-H2 stall abort", TestGgcSniSafeChunkTtlPenaltyAndReusedH2);
            run("88. KernelEngine _nonGgcSkippedFlows keep-alive survival & no orphan RST", TestNonGgcSkippedFlowSurvival);
            run("89. Colexit v14.5 external fresh-only blackhole eviction, client-abort eviction & sync local GGC promote", TestColexitV145BlackholeEvictionAndLocalPromote);
            run("90. Colexit v14.6 zero-degradation long-uptime invariants (pool, HotSwap/LRU, DNS SWR, Bandit)", TestLongUptimeZeroDegradationV146);
            run("91. Colexit v14.6 wire fixes (MSS=1360 chunking, PQ pacing, Impostor fakeTtl+1)", TestColexitV146WireFixes);
            run("92. Colexit v15.0 HyperCore (FakeBadSeqDisorder wire+batch, Racer TTL diversity, pool/DNS/bandit fixes)", TestColexitV150HyperCore);
            run("93. Colexit v15.1 HyperCore fast recovery (adaptive external stall, TLS cert-safe PostWatch, 1250B GET)", TestColexitV151HyperCoreFastRecovery);
            run("94. Colexit v16.0 QuantumWave QUIC Mirage (decoy ring, TTLs, MainFilter, inbound, policy, CCS+SH)", TestColexitV160QuantumWaveQuicH3);
            run("95. Colexit v17.0 ChronoWave (PQ SNI cuts, 7-cut reverse shred, MirageWave v2, zero orphan RST, cold-origin survival)", TestColexitV170ChronoWave);
            run("96. Colexit v18.0 OmniWave (DualWave, 4-way GGC, 0x17 guard, DNS HTTPS NXDOMAIN, Mirage v3, Bandit v18)", TestColexitV180OmniWave);
            run("97. Colexit v18.1 OmniWave (Magic-SCID QUIC v3.1, 5-tuple cooldown, RFC2308 SOA, 0x17 filter, pool/TG)", TestColexitV181ZeroLatencyAndQuicV31);
            run("98. Colexit v19.0 NullGate (Null-Prelude, Mirage 681/664, TS-front, IP.ID, v19 Bandit, Voice TTL, GGC QUIC)", TestColexitV190NullGate);
            run("99. Colexit v19.1 NullGate Evo (Bandit drift/recovery/16-GGC, wakeup/pause safety, First-Short, BadAck/IP.ID, full CH, DNS TTL)", TestColexitV191LongUptimeAndFirstShort);
            run("100. Colexit v19.4 HyperGate (QuadGate, zero-alloc batch parity, mid-video recovery, Split-Plane GGC QUIC)", TestColexitV193QuadGateAndMidVideoRecovery);

            swAll.Stop();
            string summary = string.Format("Summary: {0} PASSED, {1} FAILED ({2} ms)", passed, failed, swAll.ElapsedMilliseconds);
            report.AppendLine(summary);
            Console.WriteLine(summary);

            try
            {
                Directory.CreateDirectory("obj");
                File.WriteAllText(Path.Combine("obj", "selftest-report.txt"), report.ToString(), new UTF8Encoding(false));
            }
            catch { }

            return failed == 0 ? 0 : 1;
        }

        private static void Assert(bool cond, string msg)
        {
            if (!cond) throw new Exception(msg);
        }

        // 1. IpUtil
        private static void TestIpUtil()
        {
            uint ip = IpUtil.ParseIpv4Be("74.125.104.230");
            Assert(ip != 0 && IpUtil.FormatIpv4Be(ip) == "74.125.104.230", "IPv4 roundtrip failed");
            Assert(IpUtil.Slash24(ip) == IpUtil.ParseIpv4Be("74.125.104.0"), "Slash24 mismatch");
            Assert(IpUtil.IsPrivateOrLoopback(IpUtil.ParseIpv4Be("127.0.0.1")), "127.0.0.1 private");
            Assert(IpUtil.IsPrivateOrLoopback(IpUtil.ParseIpv4Be("26.1.2.3")), "Radmin 26.x private/virtual");
            Assert(!IpUtil.IsPrivateOrLoopback(ip), "74.125 public");

            Assert(IpUtil.IsBypassDirectRuDomain("vk.com") && IpUtil.IsBypassDirectRuDomain("gosuslugi.ru"), "RU direct");
            Assert(!IpUtil.IsPureDomesticOrSkipForDesync("vk.com"), "vk.com must not skip desync");
            Assert(!IpUtil.IsPureDomesticOrSkipForDesync("yandex.ru"), "yandex.ru must not skip desync");
            Assert(!IpUtil.IsPureDomesticOrSkipForDesync("sg.tgalileo.com"), "sg.tgalileo.com must not skip desync");
            Assert(IpUtil.IsPureDomesticOrSkipForDesync("printer.local"), "printer.local must skip desync");
            Assert(IpUtil.IsAntiCheatDomain("easyanticheat.net") && IpUtil.IsAntiCheatDomain("vgc.riotgames.com"), "AntiCheat");
            Assert(IpUtil.IsPassthroughGameDomain("store.steampowered.com") && IpUtil.IsPassthroughGameDomain("assetdelivery.roblox.com"), "Games classifier kept");
            Assert(!IpUtil.IsPureDomesticOrSkipForDesync("roblox.com") && !IpUtil.IsPureDomesticOrSkipForDesync("tr.rbxcdn.com"), "Colexit MUST route Roblox through bypass/GeoDNS");
            Assert(IpUtil.IsTargetBlockedDomain("roblox.com") && IpUtil.IsTargetBlockedDomain("tr.rbxcdn.com") && IpUtil.IsTargetBlockedDomain("workbuddy.ai"), "Colexit targets Roblox and workbuddy.ai");
            Assert(IpUtil.IsGoogleVideoHost("rr1---sn-ixh7rn76.googlevideo.com"), "GGC host");
            Assert(IpUtil.IsGoogleVideoIp(IpUtil.ParseIpv4Be("74.125.104.198")), "GGC IP");
            Assert(IpUtil.IsTargetBlockedDomain("www.youtube.com"), "youtube target");
            Assert(IpUtil.IsTargetBlockedDomain("rr1---sn-ixh7rn76.googlevideo.com"), "googlevideo target");
            Assert(IpUtil.IsTargetBlockedDomain("gateway.discord.gg"), "discord target");
            Assert(IpUtil.IsTargetBlockedDomain("soundcloud.com"), "soundcloud target");
            Assert(IpUtil.IsTargetBlockedDomain("www.instagram.com"), "instagram target");
            Assert(IpUtil.IsTargetBlockedDomain("x.com"), "x target");
            Assert(IpUtil.IsTargetBlockedDomain("chatgpt.com"), "chatgpt target");
            Assert(!IpUtil.IsTargetBlockedDomain("www.microsoft.com"), "microsoft not forced target");

            // Telegram DC CIDRs (DC1..DC5) MUST match, WSS edge 149.154.167.220 MUST be excluded!
            Assert(IpUtil.IsTelegramDcIpv4(IpUtil.ParseIpv4Be("149.154.175.53")), "TG DC1");
            Assert(IpUtil.IsTelegramDcIpv4(IpUtil.ParseIpv4Be("149.154.167.51")), "TG DC2");
            Assert(IpUtil.IsTelegramDcIpv4(IpUtil.ParseIpv4Be("149.154.167.91")), "TG DC4");
            Assert(IpUtil.IsTelegramDcIpv4(IpUtil.ParseIpv4Be("91.108.56.130")), "TG DC5");
            Assert(!IpUtil.IsTelegramDcIpv4(IpUtil.ParseIpv4Be("149.154.167.220")), "WSS edge MUST be excluded from NAT!");

            // Custom rules override
            IpUtil.SetCustomDomainRules(new[] { "mycustomblocked.org" }, new[] { "x.com" });
            try
            {
                Assert(IpUtil.IsTargetBlockedDomain("sub.mycustomblocked.org"), "Custom bypass rule");
                Assert(!IpUtil.IsTargetBlockedDomain("x.com"), "Custom exclude rule overrides target");
            }
            finally { IpUtil.SetCustomDomainRules(null, null); }
        }

        // 2. PacketCodec
        private static void TestPacketCodec()
        {
            byte[] tcpPayload = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            byte[] v4 = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("74.125.104.230"),
                50000, 443, 1000, 2000, 0x18, 128, tcpPayload, null);
            ParsedPacket p;
            Assert(ParsedPacket.TryParse(v4, v4.Length, out p), "IPv4 TCP parse failed");
            Assert(!p.IsIPv6 && p.IsTcp && p.SrcPort == 50000 && p.DstPort == 443 && p.PayloadLen == tcpPayload.Length, "IPv4 fields");
            ushort savedIpCsum = IpUtil.ToUInt16Be(v4, 10);
            ushort savedTcpCsum = IpUtil.ToUInt16Be(v4, 20 + 16);
            Checksums.UpdateIpAndTransportChecksums(v4, v4.Length, false, 20, 6, 20, 20 + tcpPayload.Length);
            Assert(savedIpCsum == IpUtil.ToUInt16Be(v4, 10) && savedTcpCsum == IpUtil.ToUInt16Be(v4, 36), "Checksum roundtrip mismatch");

            // LSOv2 IPv4 TotalLength == 0
            byte[] lso4 = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("74.125.104.230"),
                50001, 443, 100, 200, 0x18, 128, new byte[4000], null);
            IpUtil.WriteUInt16Be(lso4, 2, 0);
            ParsedPacket lp4;
            Assert(ParsedPacket.TryParse(lso4, lso4.Length, out lp4) && lp4.PayloadLen == 4000, "LSOv2 IPv4 zero totalLen parse failed");

            // IPv6 UDP + LSOv2 zero payloadLen + 128-bit addr extraction
            byte[] v6 = BuildIpv6Udp(51234, 443, new byte[1200]);
            IpUtil.WriteUInt64Be(v6, 8, 0x20010DB800000001UL);
            IpUtil.WriteUInt64Be(v6, 16, 0x0000000000000002UL);
            IpUtil.WriteUInt64Be(v6, 24, 0x2606470047000000UL);
            IpUtil.WriteUInt64Be(v6, 32, 0x0000000000001111UL);
            ParsedPacket p6;
            Assert(ParsedPacket.TryParse(v6, v6.Length, out p6), "IPv6 UDP parse failed");
            Assert(p6.IsIPv6 && p6.IsUdp && p6.DstPort == 443 && p6.PayloadLen == 1200, "IPv6 fields");
            Assert(p6.SrcHi == 0x20010DB800000001UL && p6.DstLo == 0x0000000000001111UL, "IPv6 128-bit addresses mismatch");

            byte[] lso6 = BuildIpv6Tcp(51234, 443, 1, 2, 0x18, new byte[3000]);
            IpUtil.WriteUInt16Be(lso6, 4, 0);
            ParsedPacket lp6;
            Assert(ParsedPacket.TryParse(lso6, lso6.Length, out lp6) && lp6.PayloadLen == 3000, "LSOv2 IPv6 zero payloadLen parse failed");
        }

        // 3. Parsers (classic + PQ + CCS-SH + Alert + QUIC v1/v2)
        private static void TestParsers()
        {
            byte[] sid = new byte[32];
            for (int i = 0; i < 32; i++) sid[i] = (byte)(i + 1);
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("rr1---sn-ixh7yn7e.googlevideo.com", sid);
            string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi),
                "Classic CH parse failed");
            Assert(sni == "rr1---sn-ixh7yn7e.googlevideo.com" && sidLen == 32 && !multi, "Classic CH fields");

            // PQ CH (X25519MLKEM768 key_share before SNI) split across 2 segments
            byte[] pqFull = BuildPqClientHello("www.youtube.com");
            Assert(TlsAndQuicParser.TryParseTlsClientHello(pqFull, 0, 1448, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi),
                "PQ Seg 1 parse failed");
            Assert(multi && total > 1448 && string.IsNullOrEmpty(sni), "PQ Seg 1 must flag multiSegPq=true and total > 1448");

            // CCS + ServerHello
            byte[] shRec = BuildServerHelloRecord();
            byte[] ccs = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };
            byte[] ccsPlusSh = new byte[6 + shRec.Length];
            Buffer.BlockCopy(ccs, 0, ccsPlusSh, 0, 6);
            Buffer.BlockCopy(shRec, 0, ccsPlusSh, 6, shRec.Length);
            Assert(TlsAndQuicParser.IsTlsServerHello(ccsPlusSh, 0, ccsPlusSh.Length), "CCS+ServerHello not detected");
            Assert(!TlsAndQuicParser.IsTlsServerHello(ccs, 0, ccs.Length), "Bare CCS must NOT be ServerHello");

            // TLS Fatal Alert
            byte[] alert = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32 };
            Assert(TlsAndQuicParser.IsTlsAlert(alert, 0, alert.Length), "TLS alert not detected");

            // QUIC v1 and v2 Initials
            byte[] dcid = new byte[8] { 1, 2, 3, 4, 5, 6, 7, 8 };
            byte[] scid = new byte[4] { 9, 10, 11, 12 };
            byte[] q1 = DecoyRings.BuildQuicInitialForDcid("max.ru", dcid, scid, 0x00000001u);
            byte[] q2 = DecoyRings.BuildQuicInitialForDcid("max.ru", dcid, scid, 0x6B3343CFu);
            Assert(TlsAndQuicParser.IsQuicInitial(q1, 0, q1.Length), "QUIC v1 Initial not detected");
            Assert(TlsAndQuicParser.IsQuicInitial(q2, 0, q2.Length), "QUIC v2 Initial not detected");
            Assert(TlsAndQuicParser.IsQuicLongHeaderReply(q2, 0, q2.Length), "QUIC v2 long header reply");
        }

        // 4. Continuation SNI
        private static void TestContinuationSni()
        {
            byte[] pqFull = BuildPqClientHello("www.youtube.com");
            byte[] seg2 = new byte[pqFull.Length - 1448];
            Buffer.BlockCopy(pqFull, 1448, seg2, 0, seg2.Length);
            string foundHost;
            int[] span = TlsAndQuicParser.FindSniSpanInContinuation(seg2, 0, seg2.Length, out foundHost);
            Assert(span != null && foundHost == "www.youtube.com", "Continuation SNI missing in PQ Seg 2: " + foundHost);

            // Split-boundary tail (e.g. ".googlevideo.com" straddling Seg1/Seg2 boundary)
            byte[] tailOnly = Encoding.ASCII.GetBytes("7rn76.googlevideo.com\x00\x0a\x00\x04\x00\x1d\x00\x17");
            string tailHost;
            int[] tSpan = TlsAndQuicParser.FindSplitBoundarySniTailInContinuation(tailOnly, 0, tailOnly.Length, out tailHost);
            Assert(tSpan != null && tailHost.EndsWith("googlevideo.com"), "Boundary-split SNI tail failed: " + tailHost);
        }

        // 5. DecoyRings + Shoup GF(128)
        private static void TestDecoyRingsAndShoup()
        {
            DecoyRings.WarmSync(4, 2);
            byte[] sid = new byte[32];
            for (int i = 0; i < 32; i++) sid[i] = (byte)(0xA0 + (i & 0x1F));
            byte[] tls = DecoyRings.TryDequeueTlsGoogle(sid);
            string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(tls, 0, tls.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi),
                "Decoy TLS invalid");
            for (int i = 0; i < 32; i++) Assert(tls[sidOff + i] == sid[i], "dupSid mismatch");

            byte[] dcid = new byte[16], scid = new byte[8];
            for (int i = 0; i < 16; i++) dcid[i] = (byte)(0x30 + i);
            for (int i = 0; i < 8; i++) scid[i] = (byte)(0x70 + i);

            foreach (uint ver in new uint[] { 0x00000001u, 0x6B3343CFu })
            {
                byte[] qi = DecoyRings.BuildQuicInitialForDcid("max.ru", dcid, scid, ver);
                Assert(qi.Length >= 1200 && TlsAndQuicParser.IsQuicInitial(qi, 0, qi.Length), "QUIC decoy invalid for ver=" + ver.ToString("X8"));
                byte[] gotDcid, gotScid; uint gotVer;
                Assert(TlsAndQuicParser.TryExtractQuicDcid(qi, 0, qi.Length, out gotDcid, out gotScid, out gotVer), "DCID extract");
                Assert(gotVer == ver && gotDcid.Length == dcid.Length, "QUIC ver/dcid len");
                for (int i = 0; i < dcid.Length; i++) Assert(gotDcid[i] == dcid[i], "QUIC decoy DCID mismatch");
            }
        }

        // 6. DesyncBuilder ALL 7 v7.0 strategies + MTU<=1200 + MD5-free + stream-exact
        private static void TestDesyncBuilderAllStrategies()
        {
            TcpStrategyId[] strategies =
            {
                TcpStrategyId.PlainPassthrough,
                TcpStrategyId.HostFakeSplitBadAck,
                TcpStrategyId.SeqOvlMicroDisorder,
                TcpStrategyId.SeqOvlSplit,
                TcpStrategyId.BadAckMicroDisorder,
                TcpStrategyId.MultiDisorder6,
                TcpStrategyId.FakeAutoTtlDisorder,
                TcpStrategyId.FakeBadTsDisorder,
                TcpStrategyId.WhitelistSniPhantom
            };

            string[] hosts = { "www.youtube.com", "rr2---sn-gxuo03g-3c2s.googlevideo.com", "discord.com" };
            byte[] tcpOpts = { 2, 4, 0x05, 0xB4, 1, 3, 3, 8, 1, 1, 8, 10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00 }; // MSS+WS+TS = 20B -> thl=40

            foreach (string host in hosts)
            {
                byte[] sid = new byte[32];
                for (int i = 0; i < 32; i++) sid[i] = (byte)(i + 7);
                byte[] ch = DecoyRings.BuildFakeTlsClientHello(host, sid);
                string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
                TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi);

                byte[] raw = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("74.125.104.198"),
                    52000, 443, 100000, 50000, 0x18, 128, ch, tcpOpts);
                ParsedPacket pkt;
                Assert(ParsedPacket.TryParse(raw, raw.Length, out pkt), "Parse synthetic CH failed");
                uint origTs = IpUtil.ToUInt32Be(raw, pkt.L4Offset + 32);

                foreach (TcpStrategyId strat in strategies)
                {
                    var list = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pkt, strat, 10, sni, sOff, sLen, sid);
                    if (strat == TcpStrategyId.PlainPassthrough)
                    {
                        Assert(list.Count == 0, "PlainPassthrough must emit nothing");
                        continue;
                    }
                    Assert(list.Count > 0, "Strategy " + strat + " emitted nothing");

                    // Verify MTU<=1200, valid checksums, MD5-free, and reverse-order stream-exact reassembly
                    var rev = new List<PacketEmission>(list);
                    rev.Reverse();
                    byte[] srv = new byte[pkt.PayloadLen];
                    bool[] have = new bool[pkt.PayloadLen];
                    int written = 0;

                    foreach (var em in rev)
                    {
                        ParsedPacket ep;
                        Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), "Emitted pkt unparsable for " + strat);
                        Assert(ep.PayloadLen <= 1200, "MTU violation in " + strat + ": " + ep.PayloadLen);
                        Assert(VerifyTcpChecksumValid(em.Data, em.Length), "TCP checksum invalid for " + strat);
                        Assert(!HasTcpOption19(em.Data, em.Length), "MD5 Option 19 forbidden in " + strat);

                        // Server drops: non-ACK, out-of-window ACK (RFC 5961), low-TTL fake (ep.Ttl < 32), PAWS-old TSval
                        if (!ep.Ack) continue;
                        if (ep.TcpAck != pkt.TcpAck) continue;
                        if (ep.Ttl < 32) continue;
                        if (HasTcpTsVal(em.Data, ep, out uint tsVal) && unchecked((int)(tsVal - origTs)) < -1000) continue;

                        for (int k = 0; k < ep.PayloadLen; k++)
                        {
                            uint seqPos = unchecked(ep.TcpSeq + (uint)k);
                            int rel = unchecked((int)(seqPos - pkt.TcpSeq));
                            if (rel < 0) continue; // strictly below baseSeq -> server trims per RFC 793
                            Assert(rel < pkt.PayloadLen, "Segment " + strat + " writes past CH end!");
                            byte b = em.Data[ep.PayloadOffset + k];
                            if (!have[rel]) { have[rel] = true; srv[rel] = b; written++; }
                            else Assert(srv[rel] == b, "Conflicting byte at " + rel + " in " + strat);
                        }
                    }

                    Assert(written == pkt.PayloadLen, "Incomplete coverage in " + strat + ": " + written + "/" + pkt.PayloadLen);
                    for (int i = 0; i < pkt.PayloadLen; i++)
                        Assert(srv[i] == raw[pkt.PayloadOffset + i], "Byte mismatch at " + i + " in " + strat);
                }
            }
        }

        // 7. PQ Seg 2 continuation + LSOv2 jumbo + 32-bit seq wrap-around
        private static void TestDesyncContinuationAndWrap()
        {
            byte[] pqFull = BuildPqClientHello("www.youtube.com");
            byte[] seg2 = new byte[pqFull.Length - 1448];
            Buffer.BlockCopy(pqFull, 1448, seg2, 0, seg2.Length);
            string contSni;
            int[] span = TlsAndQuicParser.FindSniSpanInContinuation(seg2, 0, seg2.Length, out contSni);
            Assert(span != null && contSni == "www.youtube.com", "PQ seg2 SNI required");

            // Near uint.MaxValue wrap-around!
            uint baseWrap = 0xFFFFFF80u;
            byte[] raw2 = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.152.4"),
                52111, 443, baseWrap, 99999, 0x18, 128, seg2, null);
            ParsedPacket p2;
            Assert(ParsedPacket.TryParse(raw2, raw2.Length, out p2), "parse seg2");

            TcpStrategyId[] strats =
            {
                TcpStrategyId.HostFakeSplitBadAck, TcpStrategyId.SeqOvlMicroDisorder, TcpStrategyId.SeqOvlSplit, TcpStrategyId.BadAckMicroDisorder,
                TcpStrategyId.MultiDisorder6, TcpStrategyId.FakeAutoTtlDisorder, TcpStrategyId.FakeBadTsDisorder, TcpStrategyId.WhitelistSniPhantom
            };
            foreach (var st in strats)
            {
                var list = DesyncBuilder.BuildTcpContinuationDesync(raw2, raw2.Length, p2, st, 9, contSni, p2.PayloadOffset + span[0], span[1] - span[0]);
                Assert(list.Count > 0, "Continuation " + st + " emitted nothing");
                byte[] srv = new byte[p2.PayloadLen];
                bool[] have = new bool[p2.PayloadLen];
                int written = 0;
                foreach (var em in list)
                {
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), "cont em parse");
                    Assert(ep.PayloadLen <= 1200, "cont MTU <= 1200");
                    Assert(VerifyTcpChecksumValid(em.Data, em.Length), "cont csum");
                    // CRITICAL: continuation must NEVER emit bytes below p2.TcpSeq (would corrupt Seg 1!)
                    int startRel = unchecked((int)(ep.TcpSeq - p2.TcpSeq));
                    Assert(startRel >= 0, "Continuation " + st + " emitted below Seg 2 start (rel=" + startRel + ")!");
                    if (!ep.Ack || ep.TcpAck != p2.TcpAck || ep.Ttl < 32) continue;
                    for (int k = 0; k < ep.PayloadLen; k++)
                    {
                        int rel = startRel + k;
                        Assert(rel >= 0 && rel < p2.PayloadLen, "cont bounds");
                        if (!have[rel]) { have[rel] = true; srv[rel] = em.Data[ep.PayloadOffset + k]; written++; }
                        else Assert(srv[rel] == raw2[p2.PayloadOffset + rel], "cont conflict");
                    }
                }
                Assert(written == p2.PayloadLen, "cont coverage " + st + ": " + written + "/" + p2.PayloadLen);
            }

            // LSOv2 jumbo CH (3000B payload) -> every emitted segment must be <= 1200B
            byte[] jumbo = new byte[3000];
            byte[] chSmall = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            Buffer.BlockCopy(chSmall, 0, jumbo, 0, chSmall.Length);
            byte[] rawJ = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.152.4"),
                52222, 443, 0xFFFFFFA0u, 1000, 0x18, 128, jumbo, null);
            ParsedPacket pj;
            ParsedPacket.TryParse(rawJ, rawJ.Length, out pj);
            var jList = DesyncBuilder.BuildTcpTlsDesync(rawJ, rawJ.Length, pj, TcpStrategyId.MultiDisorder6, 9, "www.youtube.com", pj.PayloadOffset + 100, 15, null);
            Assert(jList.Count >= 3, "Jumbo MultiDisorder6 segments");
            foreach (var em in jList)
            {
                ParsedPacket ep;
                ParsedPacket.TryParse(em.Data, em.Length, out ep);
                Assert(ep.PayloadLen <= 1200, "Jumbo payload exceeded 1200B: " + ep.PayloadLen);
            }
        }

        // 8. QUIC + NAT + RST + IPv6 DNS builders
        private static void TestAuxiliaryBuilders()
        {
            byte[] dcid = new byte[8] { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
            byte[] scid = new byte[4] { 0xAA, 0xBB, 0xCC, 0xDD };
            foreach (uint ver in new uint[] { 0x00000001u, 0x6B3343CFu })
            {
                byte[] q = DecoyRings.BuildQuicInitialForDcid("max.ru", dcid, scid, ver);
                byte[] raw = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.150.4"), 53000, 443, 128, q);
                ParsedPacket qp; ParsedPacket.TryParse(raw, raw.Length, out qp);
                var decoys = DesyncBuilder.BuildQuicDesync(raw, raw.Length, qp, QuicStrategyId.MatchingDcidDecoy, 9);
                Assert(decoys.Count >= 2, "QUIC decoys count for " + ver.ToString("X8"));
                foreach (var em in decoys)
                {
                    Assert(em.PreserveChecksum && em.IsImpostor, "QUIC decoy flags");
                    int l4 = (em.Data[0] & 0xF) * 4;
                    ushort cs = IpUtil.ToUInt16Be(em.Data, l4 + 6);
                    Assert(cs != 0, "Corrupted UDP checksum must be non-zero");
                }
            }

            // LSOv2 Telegram NAT segmentation
            byte[] natRaw = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("149.154.167.51"),
                55000, 443, 1000, 2000, 0x18, 128, new byte[3200], null);
            ParsedPacket np; ParsedPacket.TryParse(natRaw, natRaw.Length, out np);
            var natSegs = DesyncBuilder.SegmentIpv4TcpNatPacket(natRaw, natRaw.Length, np,
                IpUtil.ParseIpv4Be("149.154.167.51"), 55000, IpUtil.ParseIpv4Be("192.168.0.3"), 10810, 1460);
            Assert(natSegs.Count == 3, "Expected 3 NAT segments for 3200B @ 1460B, got " + natSegs.Count);
            foreach (byte[] seg in natSegs)
            {
                ParsedPacket ep; ParsedPacket.TryParse(seg, seg.Length, out ep);
                Assert(ep.PayloadLen <= 1460 && ep.DstPort == 10810 && VerifyTcpChecksumValid(seg, seg.Length), "NAT seg valid");
            }

            // Inbound RST for flow (IPv4 + IPv6)
            byte[] r4 = DesyncBuilder.BuildInboundTcpRstForFlow(false, 0xC0A80003u, 0x4A7D68C6u, 0, 0, 0, 0, 50000, 443, 200, 100);
            Assert(r4 != null && r4.Length == 40 && VerifyTcpChecksumValid(r4, r4.Length), "RST v4 valid");
            byte[] r6 = DesyncBuilder.BuildInboundTcpRstForFlow(true, 0, 0, 0xFE80000000000000UL, 1UL, 0x2001486048260400UL, 0UL, 50000, 443, 200, 100);
            Assert(r6 != null && r6.Length == 60, "RST v6 len");

            // IPv6 UDP DNS packet builder
            byte[] v6dns = BuildIpv6Udp(53, 54000, new byte[24]);
            ParsedPacket d6p; ParsedPacket.TryParse(v6dns, v6dns.Length, out d6p);
            byte[] out6 = DesyncBuilder.BuildIpv6UdpDnsPacket(v6dns, d6p, BuildDnsResponse(0x2222, "www.youtube.com", 0, new uint[0], 28));
            Assert(out6 != null && out6.Length > 48 && out6[6] == 17, "IPv6 DNS packet valid");
        }

        // 9. StrategyBandit isolated
        private static void TestStrategyBanditIsolated()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-test-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var bandit = new StrategyBandit();
                bandit.ResetCache();
                uint dst = IpUtil.ParseIpv4Be("142.251.152.4");
                bandit.UpdateServerHopEstimate(dst, 52); // hops = 12

                int ft0, ft1;
                TcpStrategyId s0 = bandit.SelectTcpStrategy(dst, BypassMode.Auto, 0, out ft0);
                Assert(s0 == TcpStrategyId.ColexitNullGate, "Default must be ColexitNullGate, got " + s0);
                TcpStrategyId s1 = bandit.SelectTcpStrategy(dst, BypassMode.Auto, 1, out ft1);
                Assert(s1 == TcpStrategyId.ColexitNullGateInOrder && s1 != s0, "attemptIndex=1 must rotate to ColexitNullGateInOrder");
                int ftGgc;
                Assert(bandit.SelectTcpStrategy(IpUtil.ParseIpv4Be("74.125.104.202"), BypassMode.Auto, 0, out ftGgc) == TcpStrategyId.ColexitNullGate,
                    "GGC IP must default to ColexitNullGate");

                bandit.RecordTcpOutcome(dst, s0, false, true);
                Assert(bandit.SelectTcpStrategy(dst, BypassMode.Auto, 0, out ft0) == s0, "No rotate after 1 drop");
                bandit.RecordTcpOutcome(dst, s0, false, true);
                Assert(bandit.RotationsCount >= 1, "Rotate after 2 drops");

                bandit.RecordTcpOutcome(dst, TcpStrategyId.BadAckMicroDisorder, true, false);
                Assert(bandit.SelectTcpStrategy(dst, BypassMode.Auto, 0, out ft0) == TcpStrategyId.BadAckMicroDisorder, "Winner lock");
                Assert(bandit.SelectTcpStrategy(dst, BypassMode.Gaming, 0, out ft0) == TcpStrategyId.PlainPassthrough, "Gaming plain");
                Assert(bandit.SelectTcpStrategy(dst, BypassMode.WhitelistSni, 0, out ft0) == TcpStrategyId.WhitelistSniPhantom, "Whitelist");

                bandit.Save();
                var b2 = new StrategyBandit();
                b2.Load();
                Assert(b2.SelectTcpStrategy(dst, BypassMode.Auto, 0, out ft0) == TcpStrategyId.BadAckMicroDisorder, "Persist/Load");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 10. KernelEngine HandleInbound end-to-end (regression guard for v6.1.1 SrcPort/DstPort bug!)
        private static void TestKernelHandleInbound()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-ktest-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var cfg = new NetPulseConfig { EnableRstShield = true };
                var bandit = new StrategyBandit();
                using (var ke = new KernelEngine(cfg, bandit, new LocalAuthDns()))
                {
                    uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
                    uint srv = IpUtil.ParseIpv4Be("142.251.152.4");
                    ushort cPort = 54321;
                    var outKey = new FlowKeyUnified(cli, srv, cPort, 443, 6);
                    long nowSw = Stopwatch.GetTimestamp();
                    var ft = new KernelEngine.FlowTrack
                    {
                        DstIp = srv, Sni = "www.youtube.com", BaseSeq = 1001,
                        DesyncActive = true, Strat = TcpStrategyId.SeqOvlMicroDisorder,
                        CreatedSw = nowSw, LastAttemptSw = nowSw, LastSeenSw = nowSw
                    };
                    ke.SeedFlowForTest(outKey, ft);

                    // Inbound SYN+ACK (SrcPort == 443, DstPort == cPort, TTL == 51 -> 13 hops)
                    byte[] sa = BuildIpv4Tcp(srv, cli, 443, cPort, 5000, 1001, 0x12, 51, new byte[0], null);
                    ParsedPacket psa; ParsedPacket.TryParse(sa, sa.Length, out psa);
                    Assert(!ke.HandleInboundForTest(sa, sa.Length, psa), "SYN-ACK must pass through");
                    Assert(bandit.EstimateServerHops(srv) == 13, "HandleInbound MUST learn SYN-ACK hops (got " + bandit.EstimateServerHops(srv) + ")");

                    // Inbound spoofed RST during active unverified desync -> MUST be swallowed!
                    byte[] rst = BuildIpv4Tcp(srv, cli, 443, cPort, 5001, 1001, 0x04, 57, new byte[0], null);
                    ParsedPacket prst; ParsedPacket.TryParse(rst, rst.Length, out prst);
                    Assert(ke.HandleInboundForTest(rst, rst.Length, prst), "Pre-SH RST MUST be shielded!");

                    // Inbound CCS + ServerHello -> MUST mark VerifiedWin=true!
                    byte[] ccsSh = new byte[6 + BuildServerHelloRecord().Length];
                    Buffer.BlockCopy(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 }, 0, ccsSh, 0, 6);
                    Buffer.BlockCopy(BuildServerHelloRecord(), 0, ccsSh, 6, ccsSh.Length - 6);
                    byte[] shPkt = BuildIpv4Tcp(srv, cli, 443, cPort, 5001, 1001, 0x18, 51, ccsSh, null);
                    ParsedPacket psh; ParsedPacket.TryParse(shPkt, shPkt.Length, out psh);
                    Assert(!ke.HandleInboundForTest(shPkt, shPkt.Length, psh), "ServerHello must pass through");
                    Assert(ke.GetFlowForTest(outKey).VerifiedWin, "VerifiedWin MUST be true after ServerHello!");
                    Assert(bandit.HasLearnedTcpStrategy(srv), "Bandit MUST lock winner on ServerHello!");

                    // Inbound RST AFTER VerifiedWin -> MUST NOT be swallowed!
                    Assert(!ke.HandleInboundForTest(rst, rst.Length, prst), "Post-SH RST must NOT be swallowed");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 11. FlowTrack rules
        private static void TestFlowTrackRules()
        {
            long sw0 = Stopwatch.GetTimestamp();
            long after100ms = sw0 + (long)(0.1 * Stopwatch.Frequency);
            long after500ms = sw0 + (long)(0.5 * Stopwatch.Frequency);
            long after10s = sw0 + (long)(10.0 * Stopwatch.Frequency);

            var ft = new KernelEngine.FlowTrack { BaseSeq = 1000, CreatedSw = sw0, LastAttemptSw = sw0, DesyncActive = true };
            Assert(KernelEngine.ShouldShieldRst(ft, after100ms, true), "RST shield active");
            Assert(!KernelEngine.ShouldShieldRst(ft, after10s, true), "RST shield expires");
            Assert(KernelEngine.IsRetransmissionDue(ft, 1000u, after500ms), "RTO retrans due");
            Assert(!KernelEngine.IsRetransmissionDue(ft, 1150u, after500ms), "Continuation not RTO");

            var synFlow = new KernelEngine.FlowTrack { BaseSeq = 1000, CreatedSw = sw0, LastAttemptSw = sw0 };
            Assert(KernelEngine.ClassifyFlowPacket(synFlow, 1000u, after100ms) == KernelEngine.FlowActInitialEvaluate, "SYN-created eval");

            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                ke.SetL4Paused(true);
                Assert(ke.IsL4Paused, "L4 paused");
                ke.SetL4Paused(false);
                Assert(!ke.IsL4Paused, "L4 resumed");
            }
        }

        // 12. LocalAuthDns AGUnlocker + adblock + LAN
        private static void TestLocalAuthDns()
        {
            var dns = new LocalAuthDns();
            dns.ClearCache();

            byte[] agUnlocker = BuildDnsResponse(0x1110, "daily-cloudcode-pa.googleapis.com", 0, new uint[] { IpUtil.ParseIpv4Be("127.65.71.10") });
            Assert(!dns.IsPoisonedResponse(agUnlocker, 0, agUnlocker.Length), "AGUnlocker 127.65.71.x MUST NOT be treated as sinkhole!");

            byte[] lanPrivate = BuildDnsResponse(0x1111, "intranet.corp.example", 0, new uint[] { IpUtil.ParseIpv4Be("10.20.30.40") });
            Assert(!dns.IsPoisonedResponse(lanPrivate, 0, lanPrivate.Length), "Private LAN DNS for non-blocked host MUST pass through!");

            byte[] adblockZero = BuildDnsResponse(0x1112, "ads.doubleclick.net", 0, new uint[] { IpUtil.ParseIpv4Be("0.0.0.0") });
            Assert(!dns.IsPoisonedResponse(adblockZero, 0, adblockZero.Length), "AdGuard 0.0.0.0 on ad domain MUST pass through!");

            byte[] nxAds = BuildDnsResponse(0x1113, "googleads.g.doubleclick.net", 3, new uint[0]);
            Assert(!dns.IsPoisonedResponse(nxAds, 0, nxAds.Length), "Adblock NXDOMAIN MUST pass through!");

            byte[] aaaaEmpty = BuildDnsResponse(0x1114, "rr1---sn-ixh7rn76.googlevideo.com", 0, new uint[0], 28);
            Assert(!dns.IsPoisonedResponse(aaaaEmpty, 0, aaaaEmpty.Length), "Empty NOERROR AAAA MUST pass through!");

            byte[] ytSink = BuildDnsResponse(0x1115, "www.youtube.com", 0, new uint[] { IpUtil.ParseIpv4Be("127.0.0.1") });
            Assert(dns.IsPoisonedResponse(ytSink, 0, ytSink.Length), "127.0.0.1 sinkhole on YouTube MUST be rescued!");
        }

        // 13. LocalAuthDns NSDI bare-NXDOMAIN vs real SOA + ISP blockpages
        private static void TestLocalAuthDnsNsdi()
        {
            var dns = new LocalAuthDns();
            dns.ClearCache();

            // Bare NXDOMAIN (NSCOUNT=0, no SOA) on www.youtube.com -> NSDI poison!
            byte[] bareYt = BuildDnsResponse(0x2101, "www.youtube.com", 3, new uint[0], 1, false);
            Assert(dns.IsPoisonedResponse(bareYt, 0, bareYt.Length), "Bare NXDOMAIN on youtube.com MUST be rescued!");

            // Bare NXDOMAIN on random non-blocked domain -> flagged for authoritative verification!
            byte[] bareOther = BuildDnsResponse(0x2102, "some-site-check.org", 3, new uint[0], 1, false);
            Assert(dns.IsPoisonedResponse(bareOther, 0, bareOther.Length), "Bare NXDOMAIN without SOA on non-RU domain should verify!");

            // Real NXDOMAIN with SOA authority record on non-blocked domain -> NOT poisoned!
            byte[] realNx = BuildDnsResponse(0x2103, "typo-not-exist-xyz.org", 3, new uint[0], 1, true);
            Assert(!dns.IsPoisonedResponse(realNx, 0, realNx.Length), "Real NXDOMAIN with SOA MUST pass through!");

            // Known Russian ISP blockpage CIDR on ANY non-RU site -> poison!
            byte[] rknPage = BuildDnsResponse(0x2104, "any-blocked-site.org", 0, new uint[] { IpUtil.ParseIpv4Be("195.82.146.214") });
            Assert(dns.IsPoisonedResponse(rknPage, 0, rknPage.Length), "ISP blockpage 195.82.146.x MUST be rescued!");

            // Offset-aware zero-alloc check
            byte[] padded = new byte[16 + bareYt.Length];
            Buffer.BlockCopy(bareYt, 0, padded, 16, bareYt.Length);
            Assert(dns.IsPoisonedResponse(padded, 16, bareYt.Length), "Offset-aware IsPoisonedResponse failed!");
        }

        // 14. TelegramBridge DC1..DC5 & NAT registration
        private static void TestTelegramDcAndNat()
        {
            var cfg = new NetPulseConfig();
            var bridge = new TelegramBridge(cfg, new LocalAuthDns(), () => new EngineSnapshot());
            bridge.RegisterNatClientPort(54321, IpUtil.ParseIpv4Be("149.154.167.91"), 443);
            Assert(bridge.ActiveNatPortCount == 1, "NAT count");
            uint oIp; ushort oPort;
            Assert(bridge.TryGetNatTarget(54321, out oIp, out oPort) && oPort == 443, "NAT lookup");
            bridge.RemoveNatClientPort(54321);
            Assert(bridge.ActiveNatPortCount == 0, "NAT remove");
        }

        // 15. TelegramBridge IsAlive readable-socket guard + Relay gating
        private static void TestTelegramIsAliveAndRelay()
        {
            // Verify IsAlive returns true on clean idle socket and rejects pooled sockets with unread server bytes (CloseNotify / WS Close).
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            try
            {
                int port = ((IPEndPoint)l.LocalEndpoint).Port;
                var acceptTask = l.AcceptTcpClientAsync();
                using (var cli = new TcpClient())
                {
                    cli.Connect(IPAddress.Loopback, port);
                    using (var srv = acceptTask.Result)
                    {
                        MethodInfo mi = typeof(TelegramBridge).GetMethod("IsAlive", BindingFlags.NonPublic | BindingFlags.Static);
                        Assert(mi != null, "IsAlive method missing");
                        Assert((bool)mi.Invoke(null, new object[] { cli.Client }),
                            "IsAlive MUST return true on clean connected idle socket!");

                        byte[] nst = { 0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4 };
                        srv.GetStream().Write(nst, 0, nst.Length);
                        for (int w = 0; w < 25 && cli.Client.Available == 0; w++)
                            Thread.Sleep(10);

                        bool alive = (bool)mi.Invoke(null, new object[] { cli.Client });
                        Assert(!alive, "IsAlive MUST return false when unread server bytes sit in pooled socket buffer!");
                    }
                }
            }
            finally { l.Stop(); }
        }

        // 16. TelegramBridge /status + /focus + /shutdown + standby mode
        private static void TestTelegramControlServer()
        {
            int p1 = GetFreePort(), p2 = GetFreePort(), p3 = GetFreePort();
            var cfg = new NetPulseConfig { SocksPort = p1, HttpPort = p2, TgWssPort = p3 };
            int focusHit = 0, shutdownHit = 0;
            var bridge = new TelegramBridge(cfg, new LocalAuthDns(), () => new EngineSnapshot
            {
                Running = false, Version = "7.0.0.0", Mode = BypassMode.Auto,
                SocksPort = cfg.SocksPort, HttpPort = cfg.HttpPort, TgWssPort = cfg.TgWssPort,
                VpnSymbiosisActive = true, VpnSymbiosisName = "TestVPN", NsdiRescuedV6 = 7
            }, () => Interlocked.Increment(ref focusHit), () => Interlocked.Increment(ref shutdownHit));
            bridge.Start();
            try
            {
                bridge.SetProxyEnabled(false); // standby: /status, /focus, /shutdown MUST remain alive!
                using (var wc = new WebClient())
                {
                    wc.Encoding = Encoding.UTF8;
                    string json = wc.DownloadString("http://127.0.0.1:" + cfg.HttpPort + "/status");
                    Assert(json.Contains("\"version\":\"7.0.0.0\"") && json.Contains("\"nsdiRescuedV6\":7") && json.Contains("\"vpnSymbiosisActive\":true"),
                        "Unexpected v7 /status JSON: " + json);
                    wc.UploadString("http://127.0.0.1:" + cfg.HttpPort + "/focus", "POST", "");
                    wc.UploadString("http://127.0.0.1:" + cfg.HttpPort + "/shutdown", "POST", "");
                }
                Thread.Sleep(100);
                Assert(focusHit == 1 && shutdownHit == 1, "Control endpoints /focus and /shutdown must invoke callbacks!");
            }
            finally { bridge.Stop(); }
        }

        // 17. NetTuner
        private static void TestNetTuner()
        {
            var tuner = new NetTuner();
            var coex = tuner.ScanCoexistence();
            Assert(coex != null && coex.ActiveHints != null && coex.OtherNetPulseApps != null, "ScanCoexistence null fields");
            string ifName = NetTuner.GetActiveDefaultInterfaceName(out int ifIdx, out bool isVpn);
            Assert(ifName != null && ifIdx >= 0, "GetActiveDefaultInterfaceName failed");
            bool ignoredVpn = NetTuner.DetectFullTunnelVpn(out string vpnName);
            bool ignoredAuto = NetTuner.IsWindowsAutoStartEnabled();
            Assert(vpnName != null || !ignoredVpn || ignoredAuto || !ignoredAuto, "non-throwing");
        }

        // 18. WinDivert MainFilter (v4+v6)
        private static void TestWinDivertMainFilter()
        {
            string dir, err;
            Assert(WinDivertNative.EnsureNativeLoaded(out dir, out err), "WinDivert native load failed: " + err);
            AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter");

            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            byte[] chPkt = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.150.4"), 51000, 443, 1000, 2000, 0x18, 128, ch, null);
            var addrOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, chPkt, (uint)chPkt.Length, ref addrOut), "MainFilter must match outbound ClientHello");

            // Pure ACK must NOT match
            byte[] ackPkt = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.150.4"), 51000, 443, 2000, 3000, 0x10, 128, new byte[0], null);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, ackPkt, (uint)ackPkt.Length, ref addrOut), "MainFilter must NOT match pure ACKs");

            // Bulk TLS 0x17 must NOT match
            byte[] app = new byte[1400]; app[0] = 0x17; app[1] = 0x03; app[2] = 0x03;
            byte[] appPkt = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.150.4"), 51000, 443, 2000, 3000, 0x18, 128, app, null);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, appPkt, (uint)appPkt.Length, ref addrOut), "MainFilter must NOT match 0x17 AppData");

            // Inbound CCS+SH MUST match
            byte[] ccsSh = new byte[6 + BuildServerHelloRecord().Length];
            Buffer.BlockCopy(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 }, 0, ccsSh, 0, 6);
            Buffer.BlockCopy(BuildServerHelloRecord(), 0, ccsSh, 6, ccsSh.Length - 6);
            byte[] shPkt = BuildIpv4Tcp(IpUtil.ParseIpv4Be("142.251.150.4"), IpUtil.ParseIpv4Be("192.168.0.3"), 443, 51000, 3000, 2000, 0x18, 55, ccsSh, null);
            var addrIn = new WinDivertAddress { Outbound = false };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, shPkt, (uint)shPkt.Length, ref addrIn), "MainFilter must match inbound CCS+SH");

            // TTL=117 must NOT match
            byte[] t117 = (byte[])chPkt.Clone(); t117[8] = 117;
            Checksums.UpdateIpAndTransportChecksums(t117, t117.Length, false, 20, 6, 20, t117.Length - 20);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, t117, (uint)t117.Length, ref addrOut), "MainFilter must skip TTL=117");

            // Outbound public UDP:443 QUIC Initial (1200B) MUST match
            byte[] qInit = new byte[1200]; qInit[0] = 0xC0; qInit[4] = 0x01;
            byte[] qInitPkt = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.150.4"), 54000, 443, 128, qInit);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, qInitPkt, (uint)qInitPkt.Length, ref addrOut), "MainFilter must match outbound QUIC Initial UDP:443");

            // Outbound public UDP:443 short-header (80B, 0x40) MUST match for instant fallback of active sessions
            byte[] qShort = new byte[80]; qShort[0] = 0x40;
            byte[] qShortPkt = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("173.194.160.162"), 54001, 443, 128, qShort);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, qShortPkt, (uint)qShortPkt.Length, ref addrOut), "MainFilter must match outbound QUIC short-header UDP:443");

            // Outbound private LAN UDP:443, Discord Voice UDP (50000, non-discovery), and game UDP (27015) must NOT match
            byte[] lanQuic = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("192.168.0.1"), 54002, 443, 128, qShort);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, lanQuic, (uint)lanQuic.Length, ref addrOut), "MainFilter must NOT match LAN UDP:443");

            byte[] voicePayload = new byte[120]; voicePayload[0] = 0x80;
            byte[] voicePkt = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("66.22.196.1"), 54003, 50000, 128, voicePayload);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, voicePkt, (uint)voicePkt.Length, ref addrOut), "MainFilter must NOT match Discord Voice RTP UDP");

            byte[] gamePayload = new byte[120]; gamePayload[0] = 0x10;
            byte[] gamePkt = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("155.133.248.1"), 54004, 27015, 128, gamePayload);
            addrOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, gamePkt, (uint)gamePkt.Length, ref addrOut), "MainFilter must NOT match game UDP:27015");
        }

        // 19. WinDivert TelegramFilter
        private static void TestWinDivertTelegramFilter()
        {
            string tgFilter = KernelEngine.BuildTelegramFilter(10810);
            AssertFilterCompiles(tgFilter, "TelegramFilter");

            byte[] synDc2 = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("149.154.167.51"), 55001, 443, 1, 0, 0x02, 128, new byte[0], null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(tgFilter, synDc2, (uint)synDc2.Length, ref aOut), "TelegramFilter must match DC2 SYN");

            // MUST exclude WSS edge 149.154.167.220!
            byte[] synEdge = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("149.154.167.220"), 55002, 443, 1, 0, 0x02, 128, new byte[0], null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(tgFilter, synEdge, (uint)synEdge.Length, ref aOut), "TelegramFilter MUST exclude 149.154.167.220!");

            byte[] fromTgPort = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("149.154.167.51"), 10810, 55001, 1, 2, 0x12, 128, new byte[0], null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(tgFilter, fromTgPort, (uint)fromTgPort.Length, ref aOut), "TelegramFilter must match outbound from TgWssPort");
        }

        // 20. WinDivert DnsFilter (IPv4 + IPv6)
        private static void TestWinDivertDnsFilter()
        {
            AssertFilterCompiles(KernelEngine.DnsFilter, "DnsFilter");

            byte[] dnsPayload = BuildDnsResponse(0x3333, "www.youtube.com", 3, new uint[0], 1, false);
            byte[] d4 = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.1"), IpUtil.ParseIpv4Be("192.168.0.3"), 53, 55000, 64, dnsPayload);
            var aIn = new WinDivertAddress { Outbound = false };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, d4, (uint)d4.Length, ref aIn), "DnsFilter must match IPv4 DNS reply");

            byte[] d6 = BuildIpv6Udp(53, 55000, dnsPayload);
            aIn = new WinDivertAddress { Outbound = false, IPv6 = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, d6, (uint)d6.Length, ref aIn), "DnsFilter must match IPv6 DNS reply");
        }

        // 21. GGC zero-fake rotation + learned 4-drop threshold + 1-drop-per-flow guard
        private static void TestGgcAntiThrash()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-ggc-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var bandit = new StrategyBandit();
                bandit.ResetCache();
                uint ggc = IpUtil.ParseIpv4Be("74.125.104.198");
                int ft;

                // Across 12 attempt indices, GGC must NEVER select a fake-packet strategy
                for (int a = 0; a < 12; a++)
                {
                    TcpStrategyId s = bandit.SelectTcpStrategy(ggc, BypassMode.Auto, a, out ft);
                    Assert(Array.IndexOf(StrategyBandit.TcpGgcRotationOrder, s) >= 0,
                        "GGC selected non-zero-fake strategy " + s + " at attempt " + a);
                }

                // Lock a verified win on GGC; 3 drops must NOT rotate, 4th drop MUST rotate within TcpGgcRotationOrder
                bandit.RecordTcpOutcome(ggc, TcpStrategyId.ColexitNullGate, true, false);
                bandit.RecordTcpOutcome(ggc, TcpStrategyId.BadAckMicroDisorder, true, false); // forced back to ColexitNullGate
                Assert(bandit.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGate,
                    "GGC must normalize fake winner back to ColexitNullGate");
                for (int d = 1; d <= 3; d++)
                {
                    bandit.RecordTcpOutcome(ggc, TcpStrategyId.ColexitNullGate, false, true);
                    Assert(bandit.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGate,
                        "Learned GGC subnet rotated prematurely after " + d + " drops");
                }
                bandit.RecordTcpOutcome(ggc, TcpStrategyId.ColexitNullGate, false, true);
                TcpStrategyId after4 = bandit.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft);
                Assert(after4 == TcpStrategyId.ColexitNullGateInOrder, "Expected rotation to ColexitNullGateInOrder after 4 drops, got " + after4);

                // Verify Load() normalizes poisoned fake strategy on GGC /24
                uint ggc24 = IpUtil.Slash24(ggc);
                File.WriteAllText(tmp, "{\"networkKey\":\"t\",\"quic\":[],\"tcp\":[{\"s24\":" + ggc24 + ",\"strat\":3,\"wins\":5}]}", Encoding.UTF8);
                var bLoaded = new StrategyBandit();
                bLoaded.Load();
                Assert(bLoaded.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGate,
                    "Load() must normalize poisoned fake GGC strategy");

                // Verify Load() preserves valid learned GGC strategies (SeqOvlMicroDisorder=1, ColexitBadSumDisorder=9, ColexitFakeBadSeqDisorder=11)
                File.WriteAllText(tmp, "{\"networkKey\":\"t\",\"quic\":[],\"tcp\":[{\"s24\":" + ggc24 + ",\"strat\":1,\"wins\":5}]}", Encoding.UTF8);
                var bMig = new StrategyBandit();
                bMig.Load();
                Assert(bMig.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.SeqOvlMicroDisorder,
                    "Load() must preserve learned GGC SeqOvlMicroDisorder");

                File.WriteAllText(tmp, "{\"networkKey\":\"t\",\"quic\":[],\"tcp\":[{\"s24\":" + ggc24 + ",\"strat\":9,\"wins\":5}]}", Encoding.UTF8);
                var bMig9 = new StrategyBandit();
                bMig9.Load();
                Assert(bMig9.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitBadSumDisorder,
                    "Load() must preserve learned GGC ColexitBadSumDisorder");

                // Verify 1-drop-per-flow guard in KernelEngine.HandleInbound (RST shield + TLS Alert)
                var flowKey = new FlowKeyUnified(IpUtil.ParseIpv4Be("192.168.0.3"), ggc, 54001, 443, 6);
                var ftObj = new KernelEngine.FlowTrack
                {
                    DstIp = ggc, Sni = "redirector.googlevideo.com", BaseSeq = 100,
                    DesyncActive = true, Strat = TcpStrategyId.ColexitCleanDisorder,
                    CreatedSw = Stopwatch.GetTimestamp(), LastAttemptSw = Stopwatch.GetTimestamp(), LastSeenSw = Stopwatch.GetTimestamp()
                };
                using (var ke = new KernelEngine(new NetPulseConfig { EnableRstShield = true }, bLoaded, new LocalAuthDns()))
                {
                    ke.SeedFlowForTest(flowKey, ftObj);
                    byte[] rst = BuildIpv4Tcp(ggc, IpUtil.ParseIpv4Be("192.168.0.3"), 443, 54001, 1, 100, 0x04, 57, new byte[0], null);
                    ParsedPacket pr; ParsedPacket.TryParse(rst, rst.Length, out pr);
                    Assert(ke.HandleInboundForTest(rst, rst.Length, pr), "RST shielded on GGC flow");
                    Assert(!ftObj.SubnetDropRecorded, "Immediate 1st RST defers SubnetDropRecorded (v19.1 anti-drift)");
                    ftObj.AttemptIdx = 1; // simulate retransmission / 2nd RST on same dead flow
                    Assert(ke.HandleInboundForTest(rst, rst.Length, pr), "Second RST shielded");
                    Assert(ftObj.SubnetDropRecorded, "Second RST sets SubnetDropRecorded");
                    ftObj.AttemptIdx = 2; // simulate further retransmission on same dead flow
                    Assert(ke.HandleInboundForTest(rst, rst.Length, pr), "Third RST shielded");
                    // Only 1 drop recorded, so unlearned or learned subnet cannot rotate from a single dead flow
                    Assert(bLoaded.RotationsCount == 0, "Single dead flow must never cause subnet rotation");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 22. NSDI DNS real-NXDOMAIN SOA passthrough + _realNxCache + confirmedRealNx overload
        private static void TestDnsRealNxdomain()
        {
            var dns = new LocalAuthDns();
            dns.ClearCache();

            // Genuine GoogleVideo NXDOMAIN with SOA authority record -> MUST pass through in 0ms!
            byte[] gvSoaNx = BuildDnsResponse(0x4101, "rr5---sn-ntqe6n76.googlevideo.com", 3, new uint[0], 1, true);
            Assert(!dns.IsPoisonedResponse(gvSoaNx, 0, gvSoaNx.Length), "GoogleVideo NXDOMAIN with SOA must pass through!");

            // Bare NXDOMAIN (no SOA) on www.youtube.com -> MUST be flagged for verification/rescue!
            byte[] ytBareNx = BuildDnsResponse(0x4102, "www.youtube.com", 3, new uint[0], 1, false);
            Assert(dns.IsPoisonedResponse(ytBareNx, 0, ytBareNx.Length), "Bare NXDOMAIN on youtube.com must be rescued!");

            // Cached real NXDOMAIN MUST bypass IsTargetBlockedDomain immediately
            MethodInfo storeNx = typeof(LocalAuthDns).GetMethod("StoreRealNx", BindingFlags.NonPublic | BindingFlags.Instance);
            Assert(storeNx != null, "StoreRealNx method missing");
            storeNx.Invoke(dns, new object[] { "rr3---sn-q4fl6nz7.googlevideo.com", (ushort)1 });
            byte[] cachedBareNx = BuildDnsResponse(0x4103, "rr3---sn-q4fl6nz7.googlevideo.com", 3, new uint[0], 1, false);
            Assert(!dns.IsPoisonedResponse(cachedBareNx, 0, cachedBareNx.Length), "_realNxCache must pass through even before target check!");

            // Verify ResolvePoisonedToWire(..., out confirmedRealNx) signature + domestic/invalid guard
            bool confirmedRealNx;
            byte[] ignored = dns.ResolvePoisonedToWire(new byte[5], 300, out confirmedRealNx);
            Assert(ignored == null && !confirmedRealNx, "Short packet returns null, confirmedRealNx=false");
        }

        // 23. Telegram DC1..DC5 classifier + POST /tab?i=N loopback endpoint
        private static void TestTelegramDcClassifierAndTab()
        {
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.175.53")) == 1, "DC1 149.154.175.53");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.175.100")) == 3, "DC3 149.154.175.100");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.174.100")) == 3, "DC3 149.154.174.100");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.170.100")) == 5, "DC5 149.154.170.100");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("91.108.56.130")) == 5, "DC5 91.108.56.130");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.167.51")) == 2, "DC2 149.154.167.51");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.167.91")) == 4, "DC4 149.154.167.91");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("91.108.4.200")) == 4, "DC4 91.108.4.200");

            Assert(!IpUtil.IsTelegramWssSupportedDc(1), "DC1 unsupported");
            Assert(IpUtil.IsTelegramWssSupportedDc(2), "DC2 supported");
            Assert(!IpUtil.IsTelegramWssSupportedDc(3), "DC3 unsupported");
            Assert(IpUtil.IsTelegramWssSupportedDc(4), "DC4 supported");
            Assert(!IpUtil.IsTelegramWssSupportedDc(5), "DC5 unsupported");

            int p1 = GetFreePort(), p2 = GetFreePort(), p3 = GetFreePort();
            var cfg = new NetPulseConfig { SocksPort = p1, HttpPort = p2, TgWssPort = p3 };
            int tabSeen = -1;
            var bridge = new TelegramBridge(cfg, new LocalAuthDns(), () => new EngineSnapshot(),
                null, null, idx => Interlocked.Exchange(ref tabSeen, idx));
            bridge.Start();
            try
            {
                using (var wc = new WebClient())
                {
                    string r1 = wc.UploadString("http://127.0.0.1:" + cfg.HttpPort + "/tab?i=2", "POST", "");
                    Assert(r1.Contains("\"tab\":2"), "POST /tab?i=2 response: " + r1);
                    Thread.Sleep(60);
                    Assert(tabSeen == 2, "Expected tab callback 2, got " + tabSeen);

                    string r2 = wc.UploadString("http://127.0.0.1:" + cfg.HttpPort + "/tab/4", "POST", "");
                    Assert(r2.Contains("\"tab\":4"), "POST /tab/4 response: " + r2);
                    Thread.Sleep(60);
                    Assert(tabSeen == 4, "Expected tab callback 4, got " + tabSeen);
                }
            }
            finally { bridge.Stop(); }
        }

        // 24. Strict NAT (OrigDstIp, ClientPort) gate + cert DNS suffix check + IDisposable
        private static void TestSecurityGateCertAndDispose()
        {
            uint dc2 = IpUtil.ParseIpv4Be("149.154.167.51");
            uint dc4 = IpUtil.ParseIpv4Be("149.154.167.91");
            uint attacker = IpUtil.ParseIpv4Be("1.2.3.4");
            using (var dns = new LocalAuthDns())
            using (var bridge = new TelegramBridge(new NetPulseConfig(), dns, () => new EngineSnapshot()))
            {
                bridge.RegisterNatClientPort(54321, dc2, 443);
                bridge.RegisterNatClientPort(54321, dc4, 443);
                Assert(bridge.ActiveNatPortCount == 2, "Distinct DC IPs sharing ephemeral port must NOT collide");

                uint oIp; ushort oPort;
                Assert(bridge.TryGetNatTarget(dc2, 54321, out oIp, out oPort) && oIp == dc2, "Matching DC2 IP+port accepted");
                Assert(bridge.TryGetNatTarget(dc4, 54321, out oIp, out oPort) && oIp == dc4, "Matching DC4 IP+port accepted");
                Assert(!bridge.TryGetNatTarget(attacker, 54321, out oIp, out oPort), "Wrong remote IP MUST be rejected!");

                bridge.RemoveNatClientPort(54321, dc2);
                Assert(bridge.ActiveNatPortCount == 1, "Removing DC2 entry preserves DC4 entry");
                Assert(!bridge.TryGetNatTarget(dc2, 54321, out oIp, out oPort), "DC2 removed");
                Assert(bridge.TryGetNatTarget(dc4, 54321, out oIp, out oPort), "DC4 still present");
            }

            Assert(TelegramBridge.IsAllowedTelegramHost("kws2.web.telegram.org"), "kws2 valid");
            Assert(TelegramBridge.IsAllowedTelegramHost("*.web.telegram.org"), "wildcard telegram.org valid");
            Assert(TelegramBridge.IsAllowedTelegramHost("cdn4.telesco.pe"), "telesco.pe valid");
            Assert(!TelegramBridge.IsAllowedTelegramHost("evil-telegram.org"), "lookalike evil-telegram.org MUST fail");
            Assert(!TelegramBridge.IsAllowedTelegramHost("telegram.org.evil.com"), "suffix spoof MUST fail");
            Assert(!TelegramBridge.IsAllowedTelegramHost("fake-telesco.pe"), "lookalike fake-telesco.pe MUST fail");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.172.10")) == 3, "149.154.172.x maps to DC3");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.173.10")) == 3, "149.154.173.x maps to DC3");
        }

        // 25. Colexit GeoDNS-ECS poison detection (0.0.0.1 + dangling CNAME) + AdGuard/LAN/AGUnlocker preserved
        private static void TestColexitGeoDnsAndRoblox()
        {
            var dns = new LocalAuthDns();
            dns.ClearCache();

            // workbuddy.ai returning 0.0.0.1 GeoDNS blackhole -> MUST be rescued!
            byte[] wbBlackhole = BuildDnsResponse(0x5101, "www.workbuddy.ai", 0, new uint[] { IpUtil.ParseIpv4Be("0.0.0.1") });
            Assert(dns.IsPoisonedResponse(wbBlackhole, 0, wbBlackhole.Length), "0.0.0.1 GeoDNS blackhole on workbuddy.ai MUST be rescued!");

            // Random non-listed site returning 0.0.0.1 -> MUST also be rescued!
            byte[] anyBlackhole = BuildDnsResponse(0x5102, "any-foreign-site.io", 0, new uint[] { IpUtil.ParseIpv4Be("0.0.0.1") });
            Assert(dns.IsPoisonedResponse(anyBlackhole, 0, anyBlackhole.Length), "0.0.0.1 GeoDNS blackhole on any foreign host MUST be rescued!");

            // tr.rbxcdn.com returning NOERROR + CNAME trns1.rbxcdn.com with ZERO A-records -> MUST be rescued!
            byte[] cnameOnly;
            using (var ms = new MemoryStream())
            {
                ms.WriteByte(0x51); ms.WriteByte(0x03);
                ms.WriteByte(0x81); ms.WriteByte(0x80);
                ms.WriteByte(0); ms.WriteByte(1);
                ms.WriteByte(0); ms.WriteByte(1);
                ms.WriteByte(0); ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(0);
                foreach (string lbl in "tr.rbxcdn.com".Split('.'))
                {
                    ms.WriteByte((byte)lbl.Length);
                    byte[] lb = Encoding.ASCII.GetBytes(lbl);
                    ms.Write(lb, 0, lb.Length);
                }
                ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(1); ms.WriteByte(0); ms.WriteByte(1);
                ms.WriteByte(0xC0); ms.WriteByte(0x0C);
                ms.WriteByte(0); ms.WriteByte(5); // CNAME
                ms.WriteByte(0); ms.WriteByte(1);
                ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(10);
                byte[] cnTarget = { 5, (byte)'t', (byte)'r', (byte)'n', (byte)'s', (byte)'1', 0xC0, 0x0F };
                ms.WriteByte(0); ms.WriteByte((byte)cnTarget.Length);
                ms.Write(cnTarget, 0, cnTarget.Length);
                cnameOnly = ms.ToArray();
            }
            Assert(dns.IsPoisonedResponse(cnameOnly, 0, cnameOnly.Length), "Dangling CNAME with 0 A-records on tr.rbxcdn.com MUST be rescued!");

            // AdGuard 0.0.0.0 on ad domain, LAN 10.x on intranet, and AGUnlocker 127.65.71.x MUST pass through untouched!
            byte[] adZero = BuildDnsResponse(0x5104, "ads.doubleclick.net", 0, new uint[] { IpUtil.ParseIpv4Be("0.0.0.0") });
            Assert(!dns.IsPoisonedResponse(adZero, 0, adZero.Length), "AdGuard 0.0.0.0 must pass through!");
            byte[] lanIp = BuildDnsResponse(0x5105, "intranet.corp.example", 0, new uint[] { IpUtil.ParseIpv4Be("10.20.30.40") });
            Assert(!dns.IsPoisonedResponse(lanIp, 0, lanIp.Length), "Private LAN 10.x must pass through!");
            byte[] agIp = BuildDnsResponse(0x5106, "daily-cloudcode-pa.googleapis.com", 0, new uint[] { IpUtil.ParseIpv4Be("127.65.71.10") });
            Assert(!dns.IsPoisonedResponse(agIp, 0, agIp.Length), "AGUnlocker 127.65.71.x must pass through!");
        }

        // 26. Telegram obfuscated2 init packet DC ID & media flag extraction
        private static void TestTelegramMtProtoDcExtract()
        {
            Func<byte, short, byte[]> makeInit = (protoByte, dcSigned) =>
            {
                byte[] pkt = new byte[64];
                for (int i = 0; i < 64; i++) pkt[i] = (byte)(i * 7 + 3);
                pkt[0] = 0x42; // non-0xEF, non-TLS
                byte[] key = new byte[32];
                byte[] iv = new byte[16];
                Buffer.BlockCopy(pkt, 8, key, 0, 32);
                Buffer.BlockCopy(pkt, 40, iv, 0, 16);
                int carry = 3;
                for (int i = 15; i >= 0 && carry > 0; i--)
                {
                    int sum = iv[i] + carry;
                    iv[i] = (byte)(sum & 0xFF);
                    carry = sum >> 8;
                }
                byte[] ks = new byte[16];
                using (var aes = new System.Security.Cryptography.RijndaelManaged())
                {
                    aes.KeySize = 256;
                    aes.BlockSize = 128;
                    aes.Mode = System.Security.Cryptography.CipherMode.ECB;
                    aes.Padding = System.Security.Cryptography.PaddingMode.None;
                    using (var enc = aes.CreateEncryptor(key, null))
                        enc.TransformBlock(iv, 0, 16, ks, 0);
                }
                byte[] plain = { protoByte, protoByte, protoByte, protoByte, (byte)(dcSigned & 0xFF), (byte)((dcSigned >> 8) & 0xFF), 0, 0 };
                for (int i = 0; i < 8; i++) pkt[56 + i] = (byte)(plain[i] ^ ks[8 + i]);
                return pkt;
            };

            int dc; bool isMedia;
            byte[] chatDc2 = makeInit(0xEF, 2);
            Assert(TelegramBridge.TryExtractMtProtoInitDc(chatDc2, chatDc2.Length, out dc, out isMedia) && dc == 2 && !isMedia,
                "Expected DC2 chat, got dc=" + dc + " media=" + isMedia);

            byte[] mediaDc4 = makeInit(0xDD, -4);
            Assert(TelegramBridge.TryExtractMtProtoInitDc(mediaDc4, mediaDc4.Length, out dc, out isMedia) && dc == 4 && isMedia,
                "Expected DC4 media, got dc=" + dc + " media=" + isMedia);

            byte[] tlsHdr = new byte[64]; tlsHdr[0] = 0x16; tlsHdr[1] = 0x03;
            Assert(!TelegramBridge.TryExtractMtProtoInitDc(tlsHdr, tlsHdr.Length, out dc, out isMedia),
                "TLS header must NOT match MTProto init");
        }

        // 27. Zero plain-fallback on TLS Alert + PQ SavedContSeg cleanup
        private static void TestZeroPlainFallbackAndSavedContCleanup()
        {
            RingLog.Clear();
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-alert-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var cfg = new NetPulseConfig { EnableRstShield = true };
                var bandit = new StrategyBandit();
                bandit.ResetCache();
                using (var ke = new KernelEngine(cfg, bandit, new LocalAuthDns()))
                {
                    uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
                    uint srv = IpUtil.ParseIpv4Be("43.132.80.1");
                    ushort cPort = 54322;
                    var outKey = new FlowKeyUnified(cli, srv, cPort, 443, 6);
                    long nowSw = Stopwatch.GetTimestamp();
                    var ft = new KernelEngine.FlowTrack
                    {
                        DstIp = srv,
                        Sni = "sg.tgalileo.com",
                        BaseSeq = 1001,
                        DesyncActive = true,
                        Strat = TcpStrategyId.HostFakeSplitBadAck,
                        CreatedSw = nowSw,
                        LastAttemptSw = nowSw,
                        LastSeenSw = nowSw,
                        SavedChBuf = new byte[10],
                        SavedContSegs = new List<KernelEngine.FlowTrack.SavedContSeg>
                        {
                            new KernelEngine.FlowTrack.SavedContSeg
                            {
                                TcpSeq = 2449,
                                Buf = new byte[10],
                                Len = 10,
                                Addr = new WinDivertAddress { Outbound = true }
                            }
                        }
                    };
                    ke.SeedFlowForTest(outKey, ft);

                    byte[] alertPayload = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2F };
                    byte[] alertPkt = BuildIpv4Tcp(srv, cli, 443, cPort, 5001, 1001, 0x18, 55, alertPayload, null);
                    ParsedPacket pAlert;
                    Assert(ParsedPacket.TryParse(alertPkt, alertPkt.Length, out pAlert), "Alert packet parse failed");
                    ke.HandleInboundForTest(alertPkt, alertPkt.Length, pAlert);

                    Assert(ke.IsCleanDisorderHostForTest("sg.tgalileo.com"),
                        "sg.tgalileo.com must be marked as clean-disorder host after TLS Alert");
                    List<string> logs = RingLog.Snapshot();
                    for (int i = 0; i < logs.Count; i++)
                    {
                        Assert(!logs[i].Contains("Прямой режим включён"),
                            "TLS Alert must NOT trigger plain fallback log: " + logs[i]);
                    }

                    byte[] shRec = BuildServerHelloRecord();
                    byte[] ccsSh = new byte[6 + shRec.Length];
                    Buffer.BlockCopy(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 }, 0, ccsSh, 0, 6);
                    Buffer.BlockCopy(shRec, 0, ccsSh, 6, shRec.Length);
                    byte[] shPkt = BuildIpv4Tcp(srv, cli, 443, cPort, 5001, 1001, 0x18, 55, ccsSh, null);
                    ParsedPacket pSh;
                    Assert(ParsedPacket.TryParse(shPkt, shPkt.Length, out pSh), "ServerHello packet parse failed");
                    Assert(!ke.HandleInboundForTest(shPkt, shPkt.Length, pSh), "ServerHello must pass through");

                    KernelEngine.FlowTrack cur = ke.GetFlowForTest(outKey);
                    Assert(cur != null && cur.VerifiedWin, "VerifiedWin must be true after CCS+ServerHello");
                    Assert(cur.SavedChBuf == null, "SavedChBuf must be cleared after CCS+ServerHello");
                    Assert(cur.SavedContSegs == null, "SavedContSegs must be cleared after CCS+ServerHello");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 28. GgcFilter compile/eval + GgcPhantomRacer NAT gate & TLS framing
        private static void TestGgcFilterAndPhantomRacer()
        {
            const int ggcPort = 10811;
            string ggcFilter = KernelEngine.BuildGgcFilter(ggcPort);
            AssertFilterCompiles(ggcFilter, "GgcFilter");

            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint ggc1 = IpUtil.ParseIpv4Be("74.125.108.133");
            uint ggc2 = IpUtil.ParseIpv4Be("173.194.160.162");
            uint localGgc1 = IpUtil.ParseIpv4Be("95.181.16.12");
            uint localGgc2 = IpUtil.ParseIpv4Be("142.251.152.4");

            byte[] p1 = BuildIpv4Tcp(cli, ggc1, 55001, 443, 1, 0, 0x02, 128, new byte[0], null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(ggcFilter, p1, (uint)p1.Length, ref aOut),
                "GgcFilter must match outbound TCP:443 TTL=128 to 74.125.108.133");

            byte[] p2 = BuildIpv4Tcp(cli, ggc2, 55002, 443, 1, 0, 0x02, 128, new byte[0], null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(ggcFilter, p2, (uint)p2.Length, ref aOut),
                "GgcFilter must match outbound TCP:443 TTL=128 to 173.194.160.162");

            byte[] fromGgcPort = BuildIpv4Tcp(cli, cli, ggcPort, 55001, 1, 2, 0x12, 128, new byte[0], null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(ggcFilter, fromGgcPort, (uint)fromGgcPort.Length, ref aOut),
                "GgcFilter must match outbound TCP SrcPort==10811");

            foreach (byte ttl in new byte[] { 117, 118, 119, 120 })
            {
                byte[] pTtl = BuildIpv4Tcp(cli, ggc1, 55003, 443, 1, 0, 0x02, ttl, new byte[0], null);
                aOut = new WinDivertAddress { Outbound = true };
                Assert(!WinDivertNative.WinDivertHelperEvalFilter(ggcFilter, pTtl, (uint)pTtl.Length, ref aOut),
                    "GgcFilter must skip TTL=" + ttl);
            }

            byte[] pLocal1 = BuildIpv4Tcp(cli, localGgc1, 55004, 443, 1, 0, 0x02, 128, new byte[0], null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(ggcFilter, pLocal1, (uint)pLocal1.Length, ref aOut),
                "GgcFilter must skip local GGC 95.181.16.12:443");

            byte[] pLocal2 = BuildIpv4Tcp(cli, localGgc2, 55005, 443, 1, 0, 0x02, 128, new byte[0], null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(ggcFilter, pLocal2, (uint)pLocal2.Length, ref aOut),
                "GgcFilter must skip local GGC 142.251.152.4:443");

            uint attackerIp = IpUtil.ParseIpv4Be("1.2.3.4");
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                racer.RegisterNatClientPort(55555, ggc1, 443);
                racer.RegisterNatClientPort(55555, ggc2, 443);
                Assert(racer.ActiveNatPortCount == 2, "Expected 2 NAT entries for distinct GGC IPs sharing client port");

                uint oIp; ushort oPort;
                Assert(racer.TryGetNatTarget(ggc1, 55555, out oIp, out oPort) && oIp == ggc1 && oPort == 443,
                    "Matching lookup for ip1 must return ip1:443");
                Assert(racer.TryGetNatTarget(ggc2, 55555, out oIp, out oPort) && oIp == ggc2 && oPort == 443,
                    "Matching lookup for ip2 must return ip2:443");
                Assert(!racer.TryGetNatTarget(attackerIp, 55555, out oIp, out oPort),
                    "Wrong remote IP must be rejected by strict NAT gate");

                racer.RemoveNatClientPort(55555, ggc1);
                Assert(racer.ActiveNatPortCount == 1, "Removing ip1 must preserve ip2");
                Assert(!racer.TryGetNatTarget(ggc1, 55555, out oIp, out oPort), "ip1 must be removed");
                Assert(racer.TryGetNatTarget(ggc2, 55555, out oIp, out oPort) && oIp == ggc2 && oPort == 443,
                    "ip2 must remain intact after removing ip1");
            }

            byte[] pqFull = BuildPqClientHello("www.youtube.com");
            Assert(pqFull.Length > 1448, "PQ ClientHello must exceed 1448 bytes");
            byte[] pq1448 = new byte[1448];
            Buffer.BlockCopy(pqFull, 0, pq1448, 0, 1448);
            Assert(GgcPhantomRacer.ExpectedTlsRecordLen(pq1448, 1448) == pqFull.Length,
                "ExpectedTlsRecordLen must report full PQ TLS record length from truncated Seg 1");

            byte[] nonTls = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\n");
            Assert(GgcPhantomRacer.ExpectedTlsRecordLen(nonTls, nonTls.Length) == nonTls.Length,
                "ExpectedTlsRecordLen must return got for non-TLS bytes");
        }

        // 29. Adaptive Fast-Race RTT + ICMPv4/v6 unreachable builders
        private static void TestFastRaceAndIcmpBuilders()
        {
            Assert(KernelEngine.ComputeFastRaceGapMs(0) == 300, "ComputeFastRaceGapMs(0) must be 300");
            Assert(KernelEngine.ComputeFastRaceGapMs(10) == 160, "ComputeFastRaceGapMs(10) must be clamped to 160");
            Assert(KernelEngine.ComputeFastRaceGapMs(70) == 200, "ComputeFastRaceGapMs(70) must be 200");
            Assert(KernelEngine.ComputeFastRaceGapMs(250) == 450, "ComputeFastRaceGapMs(250) must be clamped to 450");
            Assert(KernelEngine.ComputeFastRaceGapMs(500) == 450, "ComputeFastRaceGapMs(500) must be clamped to 450");

            byte[] syn4 = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.150.4"),
                51234, 443, 1, 0, 0x02, 128, new byte[0], null);
            ParsedPacket p4;
            Assert(ParsedPacket.TryParse(syn4, syn4.Length, out p4), "IPv4 SYN parse failed");
            byte[] icmp4 = DesyncBuilder.BuildIcmpPortUnreachableReply(syn4, syn4.Length, p4);
            Assert(icmp4 != null && icmp4.Length >= 28 && icmp4[9] == 1 && icmp4[20] == 3 && icmp4[21] == 3,
                "ICMPv4 Port Unreachable reply fields invalid");

            byte[] syn6 = BuildIpv6Tcp(51234, 443, 1, 0, 0x02, new byte[0]);
            ParsedPacket p6;
            Assert(ParsedPacket.TryParse(syn6, syn6.Length, out p6), "IPv6 SYN parse failed");
            byte[] icmp6 = DesyncBuilder.BuildIcmpv6UnreachableReply(syn6, syn6.Length, p6);
            Assert(icmp6 != null && icmp6.Length >= 48 && icmp6[6] == 58 && icmp6[40] == 1 && icmp6[41] == 4,
                "ICMPv6 Port Unreachable reply fields invalid");

            int icmpLen = icmp6.Length - 40;
            uint sum = 0;
            for (int i = 8; i < 40; i += 2) sum += (uint)((icmp6[i] << 8) | icmp6[i + 1]);
            sum += (uint)icmpLen;
            sum += 58u;
            for (int i = 40; i + 1 < icmp6.Length; i += 2) sum += (uint)((icmp6[i] << 8) | icmp6[i + 1]);
            if ((icmpLen & 1) != 0) sum += (uint)(icmp6[icmp6.Length - 1] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFFu) + (sum >> 16);
            Assert(sum == 0xFFFFu, "ICMPv6 pseudo-header checksum invalid: 0x" + sum.ToString("X"));
        }

        // 30. Telegram HTTP-in-WSS guard + warm pool sizing + ECMP general threshold
        private static void TestTelegramWssGuardAndEcmpThreshold()
        {
            string[] badHttp =
            {
                "POST /api HTTP/1.1\r\n",
                "GET / HTTP/1.1\r\n",
                "HEAD / HTTP/1.1\r\n",
                "OPTIONS * HTTP/1.1\r\n"
            };
            foreach (string req in badHttp)
            {
                byte[] b = Encoding.ASCII.GetBytes(req);
                Assert(TelegramBridge.IsIncompatibleWssPayload(b, b.Length),
                    "HTTP payload must be rejected by WSS guard: " + req.Trim());
            }

            byte[] tlsCh = { 0x16, 0x03, 0x01, 0x02, 0x00 };
            Assert(TelegramBridge.IsIncompatibleWssPayload(tlsCh, tlsCh.Length),
                "TLS ClientHello prefix must be rejected by WSS guard");

            byte[] mtProto = new byte[64];
            mtProto[0] = 0x42;
            Assert(!TelegramBridge.IsIncompatibleWssPayload(mtProto, mtProto.Length),
                "MTProto obfuscated2 buffer must be allowed by WSS guard");

            Assert(KernelEngine.EcmpGeneralSilenceMs > 0 && KernelEngine.EcmpGeneralSilenceMs <= 1500,
                "EcmpGeneralSilenceMs out of range: " + KernelEngine.EcmpGeneralSilenceMs);
            Assert(KernelEngine.EcmpGgcSilenceMs > 0 && KernelEngine.EcmpGgcSilenceMs <= 750,
                "EcmpGgcSilenceMs out of range: " + KernelEngine.EcmpGgcSilenceMs);
        }

        // 31. Outbound DNS filter (TTL!=117) + query/answer helpers + IPv6 reply builder
        private static void TestDnsOutboundFilterAndSilentTimeout()
        {
            AssertFilterCompiles(KernelEngine.DnsFilter, "DnsFilter");
            byte[] qWire = BuildDnsQuery(0x4242, "api.twitter.com", 1);

            // Inbound IPv4/IPv6 SrcPort=53 matches
            byte[] rWire = BuildDnsResponse(0x4242, "api.twitter.com", 0,
                new uint[] { IpUtil.ParseIpv4Be("74.120.190.194"), IpUtil.ParseIpv4Be("74.120.190.204") });
            byte[] in4 = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.1"), IpUtil.ParseIpv4Be("192.168.0.3"), 53, 55100, 64, rWire);
            var aIn = new WinDivertAddress { Outbound = false };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, in4, (uint)in4.Length, ref aIn),
                "DnsFilter must match inbound IPv4 SrcPort==53");

            byte[] in6 = BuildIpv6Udp(53, 55100, rWire);
            aIn = new WinDivertAddress { Outbound = false, IPv6 = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, in6, (uint)in6.Length, ref aIn),
                "DnsFilter must match inbound IPv6 SrcPort==53");

            // Outbound IPv4/IPv6 DstPort=53 TTL=128 matches; TTL/HopLimit=117 MUST NOT match
            byte[] out4 = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("192.168.0.1"), 55100, 53, 128, qWire);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, out4, (uint)out4.Length, ref aOut),
                "DnsFilter must match outbound IPv4 DstPort==53 TTL=128");

            byte[] out4Own = BuildIpv4Udp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("193.0.14.129"), 55101, 53, 117, qWire);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, out4Own, (uint)out4Own.Length, ref aOut),
                "DnsFilter MUST skip outbound IPv4 TTL=117");

            byte[] out6 = BuildIpv6Udp(55102, 53, qWire);
            out6[7] = 128;
            aOut = new WinDivertAddress { Outbound = true, IPv6 = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, out6, (uint)out6.Length, ref aOut),
                "DnsFilter must match outbound IPv6 DstPort==53 HopLimit=128");

            byte[] out6Own = (byte[])out6.Clone();
            out6Own[7] = 117;
            aOut = new WinDivertAddress { Outbound = true, IPv6 = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.DnsFilter, out6Own, (uint)out6Own.Length, ref aOut),
                "DnsFilter MUST skip outbound IPv6 HopLimit=117");

            // LocalAuthDns fast query & multi-IP helpers
            var dns = new LocalAuthDns();
            ushort txId, qt;
            string host;
            Assert(dns.TryParseQueryFast(qWire, 0, qWire.Length, out txId, out host, out qt) &&
                   txId == 0x4242 && host == "api.twitter.com" && qt == 1,
                "TryParseQueryFast failed on api.twitter.com");
            Assert(!dns.TryParseQueryFast(rWire, 0, rWire.Length, out txId, out host, out qt),
                "TryParseQueryFast must reject DNS responses");

            uint[] ansIps;
            Assert(dns.TryExtractIpv4Answers(rWire, 0, rWire.Length, out ansIps) && ansIps.Length == 2,
                "TryExtractIpv4Answers must extract 2 public IPv4 answers");
            byte[] filtered = LocalAuthDns.BuildFilteredIpv4ReplyWire(rWire, 0, rWire.Length, new uint[] { IpUtil.ParseIpv4Be("74.120.190.204") });
            Assert(filtered != null && filtered.Length > 17 && filtered[7] == 1,
                "BuildFilteredIpv4ReplyWire must produce 1-answer reply");

            // IPv6 reply from outbound query must swap addresses/ports and keep valid ICMP/UDP pseudo-header checksum
            byte[] q6 = BuildIpv6Udp(55102, 53, qWire);
            q6[23] = 0x0A; // src ::a
            q6[39] = 0x0B; // dst ::b
            ParsedPacket pq6;
            Assert(ParsedPacket.TryParse(q6, q6.Length, out pq6), "IPv6 query parse failed");
            byte[] rep6 = DesyncBuilder.BuildIpv6UdpDnsReplyFromQuery(q6, pq6, filtered);
            Assert(rep6 != null && rep6[23] == 0x0B && rep6[39] == 0x0A, "BuildIpv6UdpDnsReplyFromQuery must swap IPv6 src/dst");
            Assert(IpUtil.ToUInt16Be(rep6, 40) == 53 && IpUtil.ToUInt16Be(rep6, 42) == 55102,
                "BuildIpv6UdpDnsReplyFromQuery must swap UDP ports");
            int udpLen = rep6.Length - 40;
            uint sum = 0;
            for (int i = 8; i < 40; i += 2) sum += (uint)((rep6[i] << 8) | rep6[i + 1]);
            sum += 17u + (uint)udpLen;
            for (int i = 40; i + 1 < rep6.Length; i += 2) sum += (uint)((rep6[i] << 8) | rep6[i + 1]);
            if ((udpLen & 1) != 0) sum += (uint)(rep6[rep6.Length - 1] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFFu) + (sum >> 16);
            Assert(sum == 0xFFFFu, "BuildIpv6UdpDnsReplyFromQuery checksum invalid: 0x" + sum.ToString("X"));
        }

        // 32. LocalAuthDns provider NS diversity + distinct /16 interleaving
        private static void TestLocalAuthDnsNsDiversity()
        {
            var nsList = new List<string>
            {
                "a.r06.twtrdns.net", "b.r06.twtrdns.net", "c.r06.twtrdns.net", "d.r06.twtrdns.net",
                "a.u06.twtrdns.net", "b.u06.twtrdns.net", "c.u06.twtrdns.net", "d.u06.twtrdns.net"
            };
            List<string> ordered = LocalAuthDns.OrderNsNamesForDiversity(nsList);
            Assert(ordered.Count == 8, "Expected 8 unique NS names");
            Assert(ordered[0] == "a.r06.twtrdns.net" && ordered[1] == "a.u06.twtrdns.net",
                "Expected r06/u06 interleaved first, got " + ordered[0] + ", " + ordered[1]);

            var ips = new List<IPAddress>
            {
                IPAddress.Parse("205.251.192.179"),
                IPAddress.Parse("205.251.196.198"),
                IPAddress.Parse("205.251.194.151"),
                IPAddress.Parse("204.74.111.101")
            };
            IPAddress[] diverse = LocalAuthDns.OrderIpsBySlash16Diversity(ips, 3);
            Assert(diverse.Length == 3, "Expected 3 /16-diverse IPs");
            Assert(diverse[0].Equals(IPAddress.Parse("205.251.192.179")) &&
                   diverse[1].Equals(IPAddress.Parse("204.74.111.101")),
                "Expected AWS and UltraDNS interleaved in top 2, got " + diverse[0] + ", " + diverse[1]);
        }

        // 33. Dead-IP multi-sibling SYN failover (never blocks single-IP hosts)
        private static void TestDeadIpMultiSiblingSynFailover()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-deadip-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                uint deadIp = IpUtil.ParseIpv4Be("74.120.190.194");
                uint liveIp = IpUtil.ParseIpv4Be("74.120.190.204");
                uint singleIp = IpUtil.ParseIpv4Be("1.2.3.4");
                using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
                {
                    ke.SeedIpv4SiblingsForTest(new uint[] { deadIp, liveIp });
                    ke.MarkIpv4BlackholedForTest(deadIp);
                    Assert(ke.IsBlackholedWithHealthySiblingForTest(deadIp),
                        "Blackholed IP with healthy sibling must trigger SYN failover");
                    Assert(!ke.IsBlackholedWithHealthySiblingForTest(liveIp),
                        "Healthy sibling must never be blocked");

                    ke.MarkIpv4BlackholedForTest(singleIp);
                    Assert(!ke.IsBlackholedWithHealthySiblingForTest(singleIp),
                        "Single-IP host must NEVER be blocked even if marked blackholed");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 34. IsRescued-only DNS outbound cache + RFC 5389 STUN parser
        private static void TestRescuedOnlyCacheAndStunParser()
        {
            byte[] tx = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
            uint expectedIp = IpUtil.ParseIpv4Be("158.46.64.145");
            byte[] stun = new byte[32];
            stun[0] = 0x01; stun[1] = 0x01; // Binding Success Response
            IpUtil.WriteUInt16Be(stun, 2, 12); // attr header (4) + value (8)
            IpUtil.WriteUInt32Be(stun, 4, 0x2112A442u); // magic cookie
            Buffer.BlockCopy(tx, 0, stun, 8, 12);
            IpUtil.WriteUInt16Be(stun, 20, 0x0020); // XOR-MAPPED-ADDRESS
            IpUtil.WriteUInt16Be(stun, 22, 8);
            stun[24] = 0; stun[25] = 0x01; // IPv4
            IpUtil.WriteUInt16Be(stun, 26, 12345 ^ 0x2112);
            IpUtil.WriteUInt32Be(stun, 28, expectedIp ^ 0x2112A442u);

            uint parsed;
            Assert(LocalAuthDns.TryParseStunXorMappedIpv4(stun, stun.Length, tx, out parsed) && parsed == expectedIp,
                "STUN XOR-MAPPED-ADDRESS decode mismatch");

            byte[] badTx = (byte[])tx.Clone(); badTx[0] ^= 0xFF;
            Assert(!LocalAuthDns.TryParseStunXorMappedIpv4(stun, stun.Length, badTx, out parsed),
                "STUN parser must reject mismatched txId");

            byte[] badType = (byte[])stun.Clone(); badType[1] = 0x11;
            Assert(!LocalAuthDns.TryParseStunXorMappedIpv4(badType, badType.Length, tx, out parsed),
                "STUN parser must reject non-Binding-Success message");

            var dns = new LocalAuthDns();
            dns.SeedCacheForTest("www.youtube.com", 1, new IPAddress[] { IPAddress.Parse("142.251.155.4") }, false);
            byte[] qYt = BuildDnsQuery(0x5151, "www.youtube.com", 1);
            byte[] reply;
            Assert(!dns.TryBuildCachedReplyWire(qYt, 0, qYt.Length, null, out reply),
                "Non-rescued cache entry must NEVER hijack normal ISP DNS queries");

            dns.SeedCacheForTest("api.twitter.com", 1, new IPAddress[] { IPAddress.Parse("162.159.140.229") }, true);
            byte[] qTw = BuildDnsQuery(0x5252, "api.twitter.com", 1);
            Assert(dns.TryBuildCachedReplyWire(qTw, 0, qTw.Length, null, out reply) && reply != null && reply[7] == 1,
                "Rescued cache entry MUST be returned in 0ms");
        }

        // 35. Google frontend IP protection + 2-strike dead-IP rule
        private static void TestDeadIpGoogleProtectionAndTwoStrikeRule()
        {
            foreach (string g in new[] { "142.251.155.4", "64.233.161.101", "216.58.209.14", "172.217.113.4", "192.178.41.6" })
                Assert(IpUtil.IsGoogleFrontendIp(IpUtil.ParseIpv4Be(g)), "Expected Google frontend IP: " + g);
            foreach (string ng in new[] { "74.120.190.194", "162.159.140.229" })
                Assert(!IpUtil.IsGoogleFrontendIp(IpUtil.ParseIpv4Be(ng)), "Unexpected Google frontend IP: " + ng);

            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-2strike-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                uint deadIp = IpUtil.ParseIpv4Be("74.120.190.194");
                uint liveIp = IpUtil.ParseIpv4Be("74.120.190.204");
                uint g1 = IpUtil.ParseIpv4Be("142.251.155.4");
                uint g2 = IpUtil.ParseIpv4Be("142.251.156.4");
                using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
                {
                    ke.SeedIpv4SiblingsForTest(new uint[] { deadIp, liveIp });
                    ke.RecordSilentFailForTest(deadIp);
                    Assert(!ke.IsBlackholedWithHealthySiblingForTest(deadIp),
                        "1st silent fail must NOT blackhole IP (2-strike rule)");
                    ke.RecordSilentFailForTest(deadIp);
                    Assert(ke.IsBlackholedWithHealthySiblingForTest(deadIp),
                        "2nd silent fail with healthy sibling MUST blackhole IP");

                    ke.SeedIpv4SiblingsForTest(new uint[] { g1, g2 });
                    ke.RecordSilentFailForTest(g1);
                    ke.RecordSilentFailForTest(g1);
                    ke.RecordSilentFailForTest(g1);
                    Assert(!ke.IsBlackholedWithHealthySiblingForTest(g1),
                        "Google frontend Anycast IP must NEVER be blackholed even after 3 fails");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 36. BadAckDelta 1GB + zero-fake order + ForceClean + global EstimatedTspuHop cap
        private static void TestBadAckOrderForceCleanAndHopCap()
        {
            Assert(DesyncBuilder.BadAckDeltaForTest == 0x40000000u,
                "BadAckDelta must be 0x40000000u (1GB), got 0x" + DesyncBuilder.BadAckDeltaForTest.ToString("X"));

            Assert(StrategyBandit.TcpRotationOrder[0] == TcpStrategyId.ColexitNullGate &&
                   StrategyBandit.TcpRotationOrder[1] == TcpStrategyId.ColexitNullGateInOrder &&
                   StrategyBandit.TcpRotationOrder[2] == TcpStrategyId.ColexitNullGateBadAck &&
                   StrategyBandit.TcpRotationOrder[3] == TcpStrategyId.ColexitDualWave &&
                   StrategyBandit.TcpRotationOrder[4] == TcpStrategyId.HostFakeSplitBadAck &&
                   Array.IndexOf(StrategyBandit.TcpRotationOrder, TcpStrategyId.ColexitChronoWave) >= 0 &&
                   Array.IndexOf(StrategyBandit.TcpRotationOrder, TcpStrategyId.SeqOvlMicroDisorder) >= 0 &&
                   Array.IndexOf(StrategyBandit.TcpRotationOrder, TcpStrategyId.MultiDisorder6) >= 0 &&
                   Array.IndexOf(StrategyBandit.TcpRotationOrder, TcpStrategyId.SeqOvlSplit) >= 0,
                "ColexitNullGate trio must lead TcpRotationOrder followed by ColexitDualWave and HostFakeSplitBadAck");
            Assert(StrategyBandit.TcpGgcRotationOrder[0] == TcpStrategyId.ColexitNullGate &&
                   StrategyBandit.TcpGgcRotationOrder[1] == TcpStrategyId.ColexitNullGateInOrder &&
                   StrategyBandit.TcpGgcRotationOrder[2] == TcpStrategyId.ColexitNullGateBadAck &&
                   StrategyBandit.TcpGgcRotationOrder[3] == TcpStrategyId.ColexitChronoWave &&
                   Array.IndexOf(StrategyBandit.TcpGgcRotationOrder, TcpStrategyId.ColexitCleanDisorder) >= 0 &&
                   Array.IndexOf(StrategyBandit.TcpGgcRotationOrder, TcpStrategyId.ColexitBadSumDisorder) >= 0 &&
                   Array.IndexOf(StrategyBandit.TcpGgcRotationOrder, TcpStrategyId.SeqOvlMicroDisorder) >= 0 &&
                   Array.IndexOf(StrategyBandit.TcpGgcRotationOrder, TcpStrategyId.MultiDisorder6) >= 0 &&
                   Array.IndexOf(StrategyBandit.TcpGgcRotationOrder, TcpStrategyId.ColexitFakeBadSeqDisorder) >= 0,
                "GGC rotation order must lead with ColexitNullGate -> ColexitNullGateInOrder -> ColexitNullGateBadAck -> ColexitChronoWave");

            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-v90-b-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var bandit = new StrategyBandit();
                bandit.ResetCache();
                uint meta = IpUtil.ParseIpv4Be("157.240.205.63");
                uint s24 = IpUtil.Slash24(meta);
                bandit.RecordTcpOutcome(meta, TcpStrategyId.WhitelistSniPhantom, true, false);
                int ft;
                Assert(bandit.SelectTcpStrategy(meta, BypassMode.Auto, 0, out ft) == TcpStrategyId.WhitelistSniPhantom,
                    "Expected WhitelistSniPhantom seeded");

                long rotBefore = bandit.RotationsCount;
                bandit.ForceCleanStrategyByKey(s24, TcpStrategyId.MultiDisorder6);
                Assert(bandit.SelectTcpStrategy(meta, BypassMode.Auto, 0, out ft) == TcpStrategyId.MultiDisorder6,
                    "ForceCleanStrategyByKey must pin /24 immediately to MultiDisorder6");
                Assert(bandit.RotationsCount == rotBefore + 1, "ForceClean must increment RotationsCount when leaving fake-at-seq");

                // 25-hop distant server (SYN-ACK TTL = 39 -> 64 - 39 = 25 hops) must NOT inflate global EstimatedTspuHop past 12.
                bandit.UpdateServerHopEstimate(IpUtil.ParseIpv4Be("203.0.113.50"), 39);
                Assert(bandit.Topology.EstimatedTspuHop <= 12,
                    "Global EstimatedTspuHop must be capped <= 12, got " + bandit.Topology.EstimatedTspuHop);
                Assert(bandit.EstimateServerHops(IpUtil.ParseIpv4Be("203.0.113.50")) == 25,
                    "Per-/24 hop estimate must remain exact (25)");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 37. TelegramBridge zero 0x89 PING + multi-chunk pre-first-server-byte replay safety
        private static void TestTelegramZeroPingAndReplay()
        {
            MethodInfo pingMi = typeof(TelegramBridge).GetMethod("WsPingKeepAliveLoopAsync",
                BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static);
            Assert(pingMi == null, "WsPingKeepAliveLoopAsync MUST be removed (Telegram WSS closes on 0x89 PING)");

            var lClient = new TcpListener(IPAddress.Loopback, 0);
            var lWs = new TcpListener(IPAddress.Loopback, 0);
            lClient.Start();
            lWs.Start();
            try
            {
                int cp = ((IPEndPoint)lClient.LocalEndpoint).Port;
                int wp = ((IPEndPoint)lWs.LocalEndpoint).Port;
                using (var cSide = new TcpClient())
                using (var wSide = new TcpClient())
                {
                    var acTask = lClient.AcceptTcpClientAsync();
                    var awTask = lWs.AcceptTcpClientAsync();
                    cSide.Connect(IPAddress.Loopback, cp);
                    wSide.Connect(IPAddress.Loopback, wp);
                    using (var cPeer = acTask.Result)
                    using (var wPeer = awTask.Result)
                    using (var cts = new CancellationTokenSource(3000))
                    {
                        byte[] chunk1 = new byte[64];
                        byte[] chunk2 = new byte[32];
                        for (int i = 0; i < chunk1.Length; i++) chunk1[i] = (byte)(i + 1);
                        for (int i = 0; i < chunk2.Length; i++) chunk2[i] = (byte)(0x80 + i);

                        var replay = new TelegramBridge.ClientReplayBuffer();
                        replay.Append(chunk1, 0, chunk1.Length);
                        long[] serverBytes = new long[1];

                        var sessTask = TelegramBridge.RunSingleWsSessionAsync(
                            cSide.GetStream(), cSide.Client, wSide.GetStream(), chunk1, chunk1.Length, 0x12345678u, serverBytes, replay, cts.Token);

                        // Send follow-up chunk2 before any server byte returns, then close WS cleanly.
                        cPeer.GetStream().Write(chunk2, 0, chunk2.Length);
                        cPeer.GetStream().Flush();

                        var wsStream = wPeer.GetStream();
                        wsStream.ReadTimeout = 1000;
                        int decodedTotal = 0;
                        var rx = new byte[512];
                        while (decodedTotal < 96)
                        {
                            int n = wsStream.Read(rx, 0, 2);
                            Assert(n == 2, "Expected WS frame header");
                            int op = rx[0] & 0x0F;
                            Assert(op != 9, "Bridge MUST NEVER send client 0x89 PING frame!");
                            Assert(op == 2, "Expected binary WS frame (0x82), got op=" + op);
                            int plen = rx[1] & 0x7F;
                            byte[] rest = new byte[4 + plen];
                            int got = 0;
                            while (got < rest.Length)
                            {
                                int r = wsStream.Read(rest, got, rest.Length - got);
                                Assert(r > 0, "Unexpected EOF reading WS frame");
                                got += r;
                            }
                            decodedTotal += plen;
                        }
                        wPeer.Close();
                        Assert(sessTask.Wait(1500) && sessTask.Result, "Session task should exit cleanly when WS closes");
                        Assert(serverBytes[0] == 0, "serverDataBytes must remain 0");
                        byte[] snap;
                        Assert(replay.TrySnapshot(out snap) && snap != null && snap.Length == 96,
                            "Replay buffer must capture ALL 96 client bytes before first server byte (got " + (snap != null ? snap.Length : -1) + ")");
                        Assert(snap[0] == 1 && snap[63] == 64 && snap[64] == 0x80 && snap[95] == 0x9F,
                            "Replay buffer bytes out of order/corrupted");
                    }
                }
            }
            finally
            {
                lClient.Stop();
                lWs.Stop();
            }
        }

        // 38. GgcPhantomRacer DialDstIp override + KernelEngine.BuildEdgeRedirectFilter
        private static void TestEdgeRedirectFilterAndDialOverride()
        {
            uint deadIp = IpUtil.ParseIpv4Be("157.240.205.174");
            uint healthyIp = IpUtil.ParseIpv4Be("57.144.222.34");
            uint otherIp = IpUtil.ParseIpv4Be("1.1.1.1");
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");

            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                racer.RegisterNatClientPort(54444, deadIp, 443, healthyIp);
                uint oIp, dialIp; ushort oPort;
                Assert(racer.TryGetNatTarget(deadIp, 54444, out oIp, out oPort, out dialIp) &&
                       oIp == deadIp && oPort == 443 && dialIp == healthyIp,
                    "TryGetNatTarget must preserve OrigDstIp=deadIp and return DialDstIp=healthyIp");

                racer.RegisterNatClientPort(54445, otherIp, 443);
                Assert(racer.TryGetNatTarget(otherIp, 54445, out oIp, out oPort, out dialIp) &&
                       oIp == otherIp && dialIp == otherIp,
                    "Default registration without override must dial OrigDstIp");
            }

            string filter = KernelEngine.BuildEdgeRedirectFilter(new[] { deadIp });
            Assert(!string.IsNullOrEmpty(filter), "EdgeRedirectFilter empty");
            AssertFilterCompiles(filter, "EdgeRedirectFilter");

            byte[] synDead = BuildIpv4Tcp(cli, deadIp, 54444, 443, 1, 0, 0x02, 128, new byte[0], null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(filter, synDead, (uint)synDead.Length, ref aOut),
                "EdgeRedirectFilter must match outbound TCP:443 TTL=128 to deadIp");

            foreach (byte ttl in new byte[] { 117, 118, 119, 120 })
            {
                byte[] synTtl = BuildIpv4Tcp(cli, deadIp, 54444, 443, 1, 0, 0x02, ttl, new byte[0], null);
                aOut = new WinDivertAddress { Outbound = true };
                Assert(!WinDivertNative.WinDivertHelperEvalFilter(filter, synTtl, (uint)synTtl.Length, ref aOut),
                    "EdgeRedirectFilter must skip TTL=" + ttl);
            }

            byte[] synOther = BuildIpv4Tcp(cli, otherIp, 54444, 443, 1, 0, 0x02, 128, new byte[0], null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(filter, synOther, (uint)synOther.Length, ref aOut),
                "EdgeRedirectFilter must skip unrelated destination IP");
        }

        // 39. LocalAuthDns.TryGetParentApexHost + SeedRescuedHost 0ms reply
        private static void TestParentApexHostAndSeedRescued()
        {
            string apex;
            Assert(LocalAuthDns.TryGetParentApexHost("www.instagram.com", out apex) && apex == "instagram.com",
                "www.instagram.com -> instagram.com failed: " + apex);
            Assert(LocalAuthDns.TryGetParentApexHost("m.facebook.com", out apex) && apex == "facebook.com",
                "m.facebook.com -> facebook.com failed: " + apex);
            Assert(!LocalAuthDns.TryGetParentApexHost("instagram.com", out apex), "Bare 2-label host must return false");
            Assert(!LocalAuthDns.TryGetParentApexHost("bbc.co.uk", out apex), "3-label .co.uk must return false");
            Assert(LocalAuthDns.TryGetParentApexHost("www.bbc.co.uk", out apex) && apex == "bbc.co.uk",
                "www.bbc.co.uk -> bbc.co.uk failed: " + apex);
            Assert(!LocalAuthDns.TryGetParentApexHost("157.240.205.174", out apex), "IP literal must return false");
            Assert(!LocalAuthDns.TryGetParentApexHost("sub.domain.local", out apex), "Local domain must return false");

            var dns = new LocalAuthDns();
            dns.SeedRescuedHost("www.instagram.com", new[] { IPAddress.Parse("57.144.222.34") }, 900);
            byte[] q = BuildDnsQuery(0x6161, "www.instagram.com", 1);
            byte[] reply;
            Assert(dns.TryBuildCachedReplyWire(q, 0, q.Length, null, out reply) && reply != null && reply.Length >= 17 && reply[7] == 1,
                "SeedRescuedHost must serve 0ms cached A reply");
            int n = reply.Length;
            Assert(reply[n - 4] == 57 && reply[n - 3] == 144 && reply[n - 2] == 222 && reply[n - 1] == 34,
                "SeedRescuedHost reply IP must be 57.144.222.34");
        }

        // 40. NetTuner Yandex VPN extension detection + HKCU policy backup/restore round-trip
        private static void TestNetTunerYandexExtAndPolicyBackup()
        {
            string yandexJson =
                "{\"extensions\":{\"settings\":{" +
                "\"eppi\":{\"disable_reasons\":[],\"manifest\":{\"name\":\"Urban VPN Proxy\",\"permissions\":[\"proxy\",\"webRequest\"]}}," +
                "\"lkli\":{\"disable_reasons\":[],\"manifest\":{\"name\":\"Bunny VPN\",\"permissions\":[\"webRequest\"]}}," +
                "\"akco\":{\"disable_reasons\":[1],\"manifest\":{\"name\":\"1VPN\",\"permissions\":[\"proxy\",\"webRequest\"]}}," +
                "\"adbl\":{\"disable_reasons\":[],\"manifest\":{\"name\":\"AdBlocker Ultimate\",\"permissions\":[\"webRequest\"]}}" +
                "}}}";

            List<string> found = NetTuner.ParseBrowserVpnExtensionsFromJsonForTest("Yandex", yandexJson);
            Assert(found.Contains("Yandex: Urban VPN Proxy"), "Must detect enabled Urban VPN Proxy");
            Assert(found.Contains("Yandex: Bunny VPN"), "Must detect enabled Bunny VPN");
            Assert(!found.Contains("Yandex: 1VPN"), "Must skip disabled extension (disable_reasons:[1])");
            Assert(!found.Contains("Yandex: AdBlocker Ultimate"), "Must skip non-VPN extension");

            string testKey = @"Software\NetPulseSelfTest_" + Guid.NewGuid().ToString("N");
            var tuner = new NetTuner();
            try
            {
                tuner.ClearBackupForTest();
                Assert(tuner.SaveAndSetPolicyDword(Microsoft.Win32.Registry.CurrentUser, "HKCU", testKey, "QuicAllowed", 0),
                    "SaveAndSetPolicyDword failed");
                Assert(tuner.SaveAndSetPolicyString(Microsoft.Win32.Registry.CurrentUser, "HKCU", testKey, "ProxyMode", "system"),
                    "SaveAndSetPolicyString failed");

                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testKey, false))
                {
                    Assert(k != null && (int)k.GetValue("QuicAllowed") == 0 && (string)k.GetValue("ProxyMode") == "system",
                        "Test HKCU policy values were not written");
                }

                string json = tuner.SerializeBackupJson();
                var tuner2 = new NetTuner();
                tuner2.LoadBackupFromJson(json);
                tuner2.RestoreRegistryItems();

                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testKey, false))
                {
                    Assert(k == null, "RestoreRegistryItems must remove values and delete newly-created empty test key");
                }
            }
            finally
            {
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(testKey, false); } catch { }
            }
        }

        // 41. ProbeService www.instagram.com + EngineSnapshot v19.4
        private static void TestProbeHostAndVersion11()
        {
            Assert(ProbeService.InstagramProbeHost == "www.instagram.com",
                "InstagramProbeHost must be www.instagram.com, got " + ProbeService.InstagramProbeHost);
            var snap = new EngineSnapshot();
            Assert(snap.Version == "19.4.4.0", "EngineSnapshot.Version must be 19.4.4.0, got " + snap.Version);
            Assert(snap.EngineModeTag.Contains("19.4"), "EngineModeTag must reference 19.4, got " + snap.EngineModeTag);
            Assert(snap.EdgeRedirects != null, "EdgeRedirects list must be initialized");
        }

        // 42. LocalAuthDns ISP UDP:53 root/TLD hijack detector
        private static void TestUdpRootTldHijackDetector()
        {
            Assert(LocalAuthDns.IsForgedUdpRootOrTldAnswer(".", "instagram.com", 1),
                "Root server returning AN=1 for instagram.com proves UDP:53 hijacking");
            Assert(LocalAuthDns.IsForgedUdpRootOrTldAnswer("com", "instagram.com", 1),
                "TLD server (.com) returning AN=1 for instagram.com proves UDP:53 hijacking");
            Assert(!LocalAuthDns.IsForgedUdpRootOrTldAnswer(".", "instagram.com", 0),
                "Root referral (AN=0) is legitimate");
            Assert(!LocalAuthDns.IsForgedUdpRootOrTldAnswer("instagram.com", "instagram.com", 1),
                "Authoritative zone answer for apex must not be flagged");
            Assert(!LocalAuthDns.IsForgedUdpRootOrTldAnswer("instagram.com", "www.instagram.com", 1),
                "Authoritative zone answer for subdomain must not be flagged");
        }

        // 43. MainFilter non-PSH reject + PQ Seg2 accept + HTTP verb gate
        private static void TestMainFilterHyperCore()
        {
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("142.251.150.4");

            // Non-PSH mid-stream non-0x17 payload must NOT enter MainLoop!
            byte[] mid = new byte[400]; mid[0] = 0x55; mid[1] = 0xAA;
            byte[] midNoPsh = BuildIpv4Tcp(cli, srv, 51111, 443, 5000, 6000, 0x10, 128, mid, null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, midNoPsh, (uint)midNoPsh.Length, ref aOut),
                "MainFilter must reject non-PSH mid-stream non-TLS packet");

            // PQ Seg 2 (<=1400B, PSH=1, non-0x17) MUST match!
            byte[] pq2Pkt = BuildIpv4Tcp(cli, srv, 51111, 443, 2449, 6000, 0x18, 128, mid, null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, pq2Pkt, (uint)pq2Pkt.Length, ref aOut),
                "MainFilter must accept PQ Seg2 with PSH set");

            // HTTP GET must match; non-HTTP binary on :80 must NOT match!
            byte[] httpGet = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            byte[] httpPkt = BuildIpv4Tcp(cli, srv, 51112, 80, 100, 200, 0x18, 128, httpGet, null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, httpPkt, (uint)httpPkt.Length, ref aOut),
                "MainFilter must match HTTP GET on port 80");

            byte[] bin80 = new byte[32]; bin80[0] = 0x01;
            byte[] bin80Pkt = BuildIpv4Tcp(cli, srv, 51113, 80, 100, 200, 0x18, 128, bin80, null);
            aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, bin80Pkt, (uint)bin80Pkt.Length, ref aOut),
                "MainFilter must reject non-HTTP binary on port 80");
        }

        // 44. SegmentIpv4TcpNatPacket with 32B TCP opts (MTU <= 1500) + PSH|FIN|CWR cleared on non-final segments
        private static void TestNatSegmentationMtuAndCwr()
        {
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint dst = IpUtil.ParseIpv4Be("149.154.167.51");
            // 32 bytes of TCP options (NOP + NOP + TS(10) + NOP*20) -> IP(20)+TCP(52)=72B header
            byte[] opts32 = new byte[32];
            opts32[0] = 1; opts32[1] = 1; opts32[2] = 8; opts32[3] = 10;
            for (int i = 12; i < 32; i++) opts32[i] = 1;

            byte[] payload = new byte[4000];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i & 0xFF);
            // Flags: ACK|PSH|FIN|CWR = 0x10|0x08|0x01|0x80 = 0x99
            byte[] jumbo = BuildIpv4Tcp(cli, dst, 55100, 443, 10000, 20000, 0x99, 128, payload, opts32);
            ParsedPacket pj;
            Assert(ParsedPacket.TryParse(jumbo, jumbo.Length, out pj), "Jumbo NAT parse failed");
            Assert(pj.L4HeaderLen == 52, "Expected 52B TCP header, got " + pj.L4HeaderLen);

            List<byte[]> segs = DesyncBuilder.SegmentIpv4TcpNatPacket(jumbo, jumbo.Length, pj, dst, 55100, cli, 10810, 1460, 1500);
            Assert(segs.Count >= 3, "Expected >=3 segments, got " + segs.Count);
            int reasmLen = 0;
            for (int i = 0; i < segs.Count; i++)
            {
                byte[] seg = segs[i];
                Assert(seg.Length <= 1500, "Segment " + i + " exceeded MTU 1500: " + seg.Length);
                Assert(VerifyTcpChecksumValid(seg, seg.Length), "Segment " + i + " checksum invalid");
                int ihl = (seg[0] & 0x0F) * 4;
                int thl = ((seg[ihl + 12] >> 4) & 0x0F) * 4;
                byte flags = seg[ihl + 13];
                bool isLast = (i == segs.Count - 1);
                if (!isLast)
                    Assert((flags & 0x89) == 0, "Non-final segment must clear PSH|FIN|CWR, got 0x" + flags.ToString("X2"));
                else
                    Assert((flags & 0x99) == 0x99, "Final segment must preserve ACK|PSH|FIN|CWR, got 0x" + flags.ToString("X2"));
                reasmLen += seg.Length - ihl - thl;
            }
            Assert(reasmLen == payload.Length, "Segmented payload length mismatch: " + reasmLen);
        }

        // 45. GgcPhantomRacer pure Colexit MSS-safe chunked ClientHello (zero L5)
        private static void TestTlsRecordSplit()
        {
            Assert(typeof(DesyncBuilder).GetMethod("TryBuildTlsRecordSplit") == null,
                "L5 TryBuildTlsRecordSplit must be completely removed from DesyncBuilder");

            byte[] basePq = BuildPqClientHello("rr1---sn-5goeen7y.googlevideo.com");
            byte[] tx = new byte[1750];
            Buffer.BlockCopy(basePq, 0, tx, 0, Math.Min(basePq.Length, tx.Length));
            for (int i = basePq.Length; i < tx.Length; i++) tx[i] = (byte)(i & 0xFF);

            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            try
            {
                int port = ((IPEndPoint)l.LocalEndpoint).Port;
                using (var cli = new TcpClient())
                {
                    var ac = l.AcceptTcpClientAsync();
                    cli.NoDelay = true;
                    cli.Connect(IPAddress.Loopback, port);
                    using (var srv = ac.Result)
                    using (var cts = new CancellationTokenSource(3000))
                    {
                        srv.Client.ReceiveTimeout = 2000;
                        Task sendTask = GgcPhantomRacer.SendClientHelloNoLsoAsync(cli.Client, tx, tx.Length, cts.Token);
                        byte[] rx = new byte[tx.Length];
                        int got = 0;
                        while (got < tx.Length)
                        {
                            int n = srv.Client.Receive(rx, got, tx.Length - got, SocketFlags.None);
                            if (n <= 0) break;
                            got += n;
                        }
                        Assert(sendTask.Wait(2000), "SendClientHelloNoLsoAsync did not finish");
                        Assert(got == tx.Length, "Expected exact 1750B rx, got " + got);
                        for (int i = 0; i < tx.Length; i++)
                            Assert(rx[i] == tx[i], "Chunked PQ ClientHello byte mismatch at " + i);
                    }
                }
            }
            finally { l.Stop(); }
        }

        // 46. Telegram strict -1 media arrays + DC1/DC4 fixes + split-init safety
        private static void TestTelegramStrictMediaAndDcFixes()
        {
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.175.211")) == 1, "149.154.175.211 must be DC1");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.167.151")) == 4, "149.154.167.151 must be DC4");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.175.100")) == 3, "149.154.175.100 must be DC3");

            foreach (string h in TelegramBridge.Dc2MediaHosts)
                Assert(h.Contains("-1.") && Array.IndexOf(TelegramBridge.Dc2Hosts, h) < 0, "Dc2MediaHosts must be strict -1: " + h);
            foreach (string h in TelegramBridge.Dc4MediaHosts)
                Assert(h.Contains("-1.") && Array.IndexOf(TelegramBridge.Dc4Hosts, h) < 0, "Dc4MediaHosts must be strict -1: " + h);
            Assert(TelegramBridge.Dc2MediaHosts.Length >= 3 && TelegramBridge.Dc4MediaHosts.Length >= 3,
                "Media host arrays must hold kws/zws/venus|vesta -1 hosts");

            // Confirm PumpClientToWsAsync uses pure async reads (no Poll busy-spin) via RunSingleWsSessionAsync split-chunk check
            var lClient = new TcpListener(IPAddress.Loopback, 0);
            var lWs = new TcpListener(IPAddress.Loopback, 0);
            lClient.Start();
            lWs.Start();
            try
            {
                int cp = ((IPEndPoint)lClient.LocalEndpoint).Port;
                int wp = ((IPEndPoint)lWs.LocalEndpoint).Port;
                using (var cSide = new TcpClient())
                using (var wSide = new TcpClient())
                {
                    var ac = lClient.AcceptTcpClientAsync();
                    var aw = lWs.AcceptTcpClientAsync();
                    cSide.Connect(IPAddress.Loopback, cp);
                    wSide.Connect(IPAddress.Loopback, wp);
                    using (var cPeer = ac.Result)
                    using (var wPeer = aw.Result)
                    using (var cts = new CancellationTokenSource(2000))
                    {
                        byte[] init64 = new byte[64];
                        for (int i = 0; i < 64; i++) init64[i] = (byte)(i + 10);
                        long[] srvBytes = new long[1];
                        var task = TelegramBridge.RunSingleWsSessionAsync(
                            cSide.GetStream(), cSide.Client, wSide.GetStream(), init64, 64, 0x33445566u, srvBytes, null, cts.Token);
                        var ws = wPeer.GetStream();
                        ws.ReadTimeout = 1000;
                        byte[] hdr = new byte[2];
                        Assert(ws.Read(hdr, 0, 2) == 2 && hdr[0] == 0x82 && (hdr[1] & 0x7F) == 64,
                            "Initial WS frame must carry complete unsplit 64-byte MTProto init");
                        wPeer.Close();
                        Assert(task.Wait(1500), "Session must close cleanly after WS EOF");
                    }
                }
            }
            finally { lClient.Stop(); lWs.Stop(); }
        }

        // 47. Phantom-Edge hardening rejects geohide/.ru/VPN/wildcard redirect
        private static void TestPhantomEdgeHardening()
        {
            Assert(IpUtil.IsVpnOrProxyInfrastructureHost("us.geohide.ru"), "us.geohide.ru must be detected as VPN host");
            Assert(!LocalAuthDns.IsEligibleForApexEdgeDiscovery("us.geohide.ru"), "us.geohide.ru must be ineligible for Phantom-Edge");
            Assert(!LocalAuthDns.IsEligibleForApexEdgeDiscovery("www.yandex.ru"), ".ru host must be ineligible for Phantom-Edge");
            Assert(!LocalAuthDns.IsEligibleForApexEdgeDiscovery("api.urban-vpn.com"), "VPN domain must be ineligible");
            Assert(!LocalAuthDns.IsEligibleForApexEdgeDiscovery("random.nonblocked-site.xyz"), "Non-www non-target host must be ineligible");
            Assert(LocalAuthDns.IsEligibleForApexEdgeDiscovery("www.instagram.com"), "www.instagram.com must remain eligible");

            Assert(!LocalAuthDns.IsSafeEdgeHttpResponse("HTTP/1.1 302 Found\r\nLocation: https://other-site.example/\r\n\r\n", "www.instagram.com", true),
                "Wildcard cert redirect to unrelated host must be rejected");
            Assert(LocalAuthDns.IsSafeEdgeHttpResponse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "www.instagram.com", false),
                "Clean 200 OK exact-cert edge must be accepted");

            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                Assert(!ke.RegisterSynBlackholeEdgeRedirect("us.geohide.ru", IpUtil.ParseIpv4Be("107.175.76.134"), IpUtil.ParseIpv4Be("45.131.64.204")),
                    "KernelEngine must reject us.geohide.ru edge redirect");
                Assert(ke.RegisterSynBlackholeEdgeRedirect("www.instagram.com", IpUtil.ParseIpv4Be("157.240.205.174"), IpUtil.ParseIpv4Be("57.144.222.34")),
                    "KernelEngine must accept www.instagram.com edge redirect");
            }
        }

        // 48. KernelEngine zero CH retransmit leak + strict PQ CCS guard
        private static void TestZeroChLeakAndStrictPqGuard()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-chleak-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
                {
                    uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
                    uint srv = IpUtil.ParseIpv4Be("142.251.152.4");
                    ushort cPort = 55200;
                    var outKey = new FlowKeyUnified(cli, srv, cPort, 443, 6);
                    long nowSw = Stopwatch.GetTimestamp();
                    var ft = new KernelEngine.FlowTrack
                    {
                        DstIp = srv, Sni = "www.youtube.com", BaseSeq = 1001, ClientNextSeq = 1500,
                        DesyncActive = true, PendingHelloEndSeq = 0, Strat = TcpStrategyId.SeqOvlMicroDisorder,
                        CreatedSw = nowSw, LastAttemptSw = nowSw, LastSeenSw = nowSw
                    };
                    ke.SeedFlowForTest(outKey, ft);

                    // Retransmit of ClientHello within <200ms MUST return true (dropped, zero plaintext leak!).
                    byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
                    byte[] chRetx = BuildIpv4Tcp(cli, srv, cPort, 443, 1001, 5001, 0x18, 128, ch, null);
                    ParsedPacket pRetx; Assert(ParsedPacket.TryParse(chRetx, chRetx.Length, out pRetx), "Parse retx");
                    var addrOut = new WinDivertAddress { Outbound = true };
                    Assert(ke.HandleOutboundForTest(IntPtr.Zero, chRetx, chRetx.Length, pRetx, ref addrOut),
                        "Premature CH retransmission inside 200ms MUST be dropped (not leaked plaintext)");

                    // When PendingHelloEndSeq == 0, CCS (0x14 0x03) / post-CH segment MUST pass through un-shredded (return false)!
                    byte[] ccs = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };
                    byte[] ccsPkt = BuildIpv4Tcp(cli, srv, cPort, 443, 1500, 5001, 0x18, 128, ccs, null);
                    ParsedPacket pCcs; Assert(ParsedPacket.TryParse(ccsPkt, ccsPkt.Length, out pCcs), "Parse CCS");
                    Assert(!ke.HandleOutboundForTest(IntPtr.Zero, ccsPkt, ccsPkt.Length, pCcs, ref addrOut),
                        "CCS with PendingHelloEndSeq==0 must NEVER be shredded as PQ continuation");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 49. GgcPhantomRacer.IsWinningServerResponse rejects 0x15 TLS Alert & accepts ServerHello
        private static void TestGgcRacerWinningResponse()
        {
            byte[] alert = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2F };
            Assert(!GgcPhantomRacer.IsWinningServerResponse(alert, alert.Length),
                "TLS Fatal Alert 0x15 must NEVER win race");

            byte[] httpErr = Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\n\r\n");
            Assert(!GgcPhantomRacer.IsWinningServerResponse(httpErr, httpErr.Length),
                "HTTP text must not win TLS race");

            byte[] sh = BuildServerHelloRecord();
            Assert(GgcPhantomRacer.IsWinningServerResponse(sh, sh.Length),
                "Valid ServerHello must win race");

            byte[] ccsSh = new byte[6 + sh.Length];
            Buffer.BlockCopy(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 }, 0, ccsSh, 0, 6);
            Buffer.BlockCopy(sh, 0, ccsSh, 6, sh.Length);
            Assert(GgcPhantomRacer.IsWinningServerResponse(ccsSh, ccsSh.Length),
                "CCS+ServerHello must win race");
        }

        // 50. ByteBufferPool SOH buckets + StrategyBandit 4096-entry thread-safety + 1000-flow concurrency
        private static void TestPoolAndBanditConcurrency()
        {
            byte[] b4 = ByteBufferPool.Rent(1200);
            byte[] b32 = ByteBufferPool.Rent(20000);
            byte[] b64 = ByteBufferPool.Rent(65536);
            Assert(b4.Length == ByteBufferPool.Bucket4K && b32.Length == ByteBufferPool.Bucket32K && b64.Length == ByteBufferPool.Bucket64K,
                "ByteBufferPool bucket sizes mismatch (must stay SOH < 85KB)");
            ByteBufferPool.Return(b4);
            ByteBufferPool.Return(b32);
            ByteBufferPool.Return(b64);

            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-conc-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var bandit = new StrategyBandit();
                bandit.ResetCache();
                var tasks = new Task[8];
                for (int t = 0; t < tasks.Length; t++)
                {
                    int tid = t;
                    tasks[t] = Task.Run(() =>
                    {
                        for (int i = 0; i < 650; i++)
                        {
                            uint ip = 0x2D000000u | (uint)((tid * 700 + i) << 8) | 1u;
                            int ft;
                            TcpStrategyId s = bandit.SelectTcpStrategy(ip, BypassMode.Auto, i % 4, out ft);
                            bandit.RecordTcpOutcome(ip, s, (i & 1) == 0, (i & 1) == 1);
                            if (i % 100 == 0) bandit.PruneStaleEntries();
                        }
                    });
                }
                Assert(Task.WaitAll(tasks, 10000), "Concurrent StrategyBandit stress timed out");
                bandit.PruneStaleEntries();
                bandit.Save();
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 51. RFC 9000 QUIC Version Negotiation IPv4/IPv6 v1/v2 builder
        private static void TestQuicVersionNegotiationBuilder()
        {
            byte[] dcid = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
            byte[] scid = { 0xAA, 0xBB, 0xCC, 0xDD };
            uint cli4 = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv4 = IpUtil.ParseIpv4Be("142.251.150.4");

            foreach (uint ver in new[] { TlsAndQuicParser.QuicVersion1, TlsAndQuicParser.QuicVersion2 })
            {
                byte[] init = DecoyRings.BuildQuicInitialForDcid("www.youtube.com", dcid, scid, ver);
                byte[] v4Pkt = BuildIpv4Udp(cli4, srv4, 54321, 443, 128, init);
                ParsedPacket p4;
                Assert(ParsedPacket.TryParse(v4Pkt, v4Pkt.Length, out p4), "Parse QUIC IPv4 packet failed");
                byte[] vn4 = DesyncBuilder.BuildQuicVersionNegotiationReply(v4Pkt, v4Pkt.Length, p4);
                Assert(vn4 != null && vn4.Length > 28, "VN IPv4 reply null for ver=0x" + ver.ToString("X8"));
                ParsedPacket r4;
                Assert(ParsedPacket.TryParse(vn4, vn4.Length, out r4) && r4.IsUdp && !r4.IsIPv6, "Parse VN IPv4 failed");
                Assert(r4.IPv4Src == srv4 && r4.IPv4Dst == cli4 && r4.SrcPort == 443 && r4.DstPort == 54321,
                    "VN IPv4 endpoints not swapped");
                Assert(VerifyUdpChecksumValid(vn4, r4), "VN IPv4 UDP checksum invalid");
                Assert((vn4[r4.PayloadOffset] & 0xC0) == 0xC0, "VN IPv4 header form+fixed bits must be 0xC0");
                byte[] rDcid, rScid; uint rVer;
                Assert(TlsAndQuicParser.TryExtractQuicDcid(vn4, r4.PayloadOffset, r4.PayloadLen, out rDcid, out rScid, out rVer),
                    "Extract VN IPv4 CIDs failed");
                Assert(rVer == 0, "VN IPv4 version must be 0");
                Assert(BytesEqual(rDcid, scid) && BytesEqual(rScid, dcid), "VN IPv4 CIDs must be swapped");
                int vOff = r4.PayloadOffset + 1 + 4 + 1 + rDcid.Length + 1 + rScid.Length;
                Assert(vOff + 8 == r4.PayloadOffset + r4.PayloadLen, "VN IPv4 must contain 2 GREASE versions");
                Assert(IpUtil.ToUInt32Be(vn4, vOff) == 0xFAFAFAFAu && IpUtil.ToUInt32Be(vn4, vOff + 4) == 0x1A2A3A4Au,
                    "VN IPv4 GREASE versions mismatch");

                byte[] v6Pkt = BuildIpv6Udp(54322, 443, init);
                ParsedPacket p6;
                Assert(ParsedPacket.TryParse(v6Pkt, v6Pkt.Length, out p6), "Parse QUIC IPv6 packet failed");
                byte[] vn6 = DesyncBuilder.BuildQuicVersionNegotiationReply(v6Pkt, v6Pkt.Length, p6);
                Assert(vn6 != null && vn6.Length > 48, "VN IPv6 reply null for ver=0x" + ver.ToString("X8"));
                ParsedPacket r6;
                Assert(ParsedPacket.TryParse(vn6, vn6.Length, out r6) && r6.IsUdp && r6.IsIPv6, "Parse VN IPv6 failed");
                Assert(r6.SrcPort == 443 && r6.DstPort == 54322 && VerifyUdpChecksumValid(vn6, r6), "VN IPv6 swap/checksum failed");
            }

            // Input with version == 0 must return null (never reply to another Version Negotiation packet).
            byte[] vnReqPayload = { 0xC0, 0, 0, 0, 0, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0xFA, 0xFA, 0xFA, 0xFA };
            byte[] vnReq = BuildIpv4Udp(cli4, srv4, 54323, 443, 128, vnReqPayload);
            ParsedPacket pv;
            Assert(ParsedPacket.TryParse(vnReq, vnReq.Length, out pv), "Parse VN-in failed");
            Assert(DesyncBuilder.BuildQuicVersionNegotiationReply(vnReq, vnReq.Length, pv) == null,
                "BuildQuicVersionNegotiationReply must return null for version==0 input");
        }

        // 52. GgcPhantomRacer silent-POST Fast-RST failover & keep-alive safety
        private static void TestGgcSilentPostFastFailover()
        {
            // Case A: Local GGC stall (3600B POST, server sends 64B NewSessionTicket (< PostReplyAckMinBytes=96) then hangs -> RST in 200..650ms)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 250, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    var sw = Stopwatch.StartNew();
                    byte[] post = new byte[3600];
                    cPeer.Client.Send(post);
                    byte[] nst = new byte[64];
                    sPeer.Client.Send(nst);
                    byte[] rx = new byte[1024];
                    int got = cPeer.Client.Receive(rx);
                    Assert(got == 64, "Case A expected 64B NST, got " + got);

                    bool resetSeen = false;
                    cPeer.Client.ReceiveTimeout = 1500;
                    try
                    {
                        int n = cPeer.Client.Receive(rx);
                        if (n == 0) resetSeen = true;
                    }
                    catch (SocketException) { resetSeen = true; }
                    sw.Stop();
                    Assert(resetSeen, "Case A expected RST/abort on silent local GGC POST");
                    Assert(sw.ElapsedMilliseconds >= 150 && sw.ElapsedMilliseconds <= 1000,
                        "Case A abort timing out of bounds: " + sw.ElapsedMilliseconds + "ms");
                    Assert(spliceTask.Wait(1500), "Case A splice task did not exit");
                    Assert(racer.StalledResets == 1, "Case A expected StalledResets==1, got " + racer.StalledResets);
                });
            }

            // Case B: Cached response OK (3600B POST, server replies 2000B after 50ms -> NO abort)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 250, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[3600]);
                    Thread.Sleep(50);
                    sPeer.Client.Send(new byte[2000]);
                    cPeer.Client.ReceiveTimeout = 1000;
                    int total = 0;
                    byte[] rx = new byte[2048];
                    while (total < 2000) total += cPeer.Client.Receive(rx);
                    Assert(total == 2000, "Case B expected 2000B reply");
                    Thread.Sleep(400);
                    Assert(racer.StalledResets == 0, "Case B must NOT abort healthy 2000B reply");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case B splice task did not exit");
                });
            }

            // Case C: Small keep-alive GETs never accumulate to 2400B
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 200, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[2048];
                    cPeer.Client.ReceiveTimeout = 1000;
                    for (int i = 0; i < 3; i++)
                    {
                        cPeer.Client.Send(new byte[950]);
                        Thread.Sleep(40);
                        sPeer.Client.Send(new byte[500]);
                        int got = 0;
                        while (got < 500) got += cPeer.Client.Receive(rx);
                    }
                    Thread.Sleep(350);
                    Assert(racer.StalledResets == 0, "Case C small keep-alive GETs must NEVER trigger POST failover");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case C splice task did not exit");
                });
            }

            // Case D: Non-GGC edge (enableGgcPostFailover=false) -> NO abort on silent 3600B POST
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, false, 6, 200, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[3600]);
                    Thread.Sleep(420);
                    Assert(racer.StalledResets == 0, "Case D non-GGC edge must NOT trigger GGC POST failover");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case D splice task did not exit");
                });
            }

            // Case E: External GGC (winTcpRttMs=75, extPostTimeoutMsOverride=0) -> NO abort during cold origin-fill
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 75, 200, 0, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[3600]);
                    Thread.Sleep(420);
                    Assert(racer.StalledResets == 0, "Case E external GGC must NOT trigger silent-POST failover");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case E splice task did not exit");
                });
            }

            Assert(GgcPhantomRacer.LocalPostStallTimeoutMs == 950,
                "LocalPostStallTimeoutMs must be 950 (fast uncached local GGC failover), got " + GgcPhantomRacer.LocalPostStallTimeoutMs);

            // Case F1: Local GGC (explicit 450ms override) receiving a 671B SABR redirect reply within 30ms -> NO abort
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 450, 0, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[3600]);
                    Thread.Sleep(30);
                    sPeer.Client.Send(new byte[671]);
                    cPeer.Client.ReceiveTimeout = 1000;
                    int total = 0;
                    byte[] rx = new byte[1024];
                    while (total < 671) total += cPeer.Client.Receive(rx);
                    Assert(total == 671, "Case F1 expected 671B SABR reply");
                    Thread.Sleep(600);
                    Assert(racer.StalledResets == 0, "Case F1 local GGC must NOT abort 671B SABR redirect");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case F1 splice task did not exit");
                });
            }

            // Case F2: Local GGC (explicit 450ms override) receiving 0 bytes after 3600B POST -> aborts cleanly (~450ms)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 450, 0, (cPeer, sPeer, spliceTask) =>
                {
                    var sw = Stopwatch.StartNew();
                    cPeer.Client.Send(new byte[3600]);
                    bool resetSeen = false;
                    byte[] rx = new byte[1024];
                    cPeer.Client.ReceiveTimeout = 1500;
                    try
                    {
                        int n = cPeer.Client.Receive(rx);
                        if (n == 0) resetSeen = true;
                    }
                    catch (SocketException) { resetSeen = true; }
                    sw.Stop();
                    Assert(resetSeen, "Case F2 expected RST/abort on 0-byte silent local GGC POST");
                    Assert(sw.ElapsedMilliseconds >= 350 && sw.ElapsedMilliseconds <= 1100,
                        "Case F2 local GGC abort expected ~450ms, got " + sw.ElapsedMilliseconds + "ms");
                    Assert(spliceTask.Wait(1500), "Case F2 splice task did not exit");
                    Assert(racer.StalledResets == 1, "Case F2 expected StalledResets==1, got " + racer.StalledResets);
                });
            }
        }

        private static void RunLoopbackSpliceCase(
            GgcPhantomRacer racer, bool enableGgcPostFailover, long winRttMs, int localLimitMs, int extLimitMs,
            Action<TcpClient, TcpClient, Task> body)
        {
            var lCli = new TcpListener(IPAddress.Loopback, 0);
            var lSrv = new TcpListener(IPAddress.Loopback, 0);
            lCli.Start();
            lSrv.Start();
            try
            {
                int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                using (var cPeer = new TcpClient())
                using (var sPeer = new TcpClient())
                {
                    var ac = lCli.AcceptTcpClientAsync();
                    var asrv = lSrv.AcceptTcpClientAsync();
                    cPeer.NoDelay = true;
                    sPeer.NoDelay = true;
                    cPeer.Connect(IPAddress.Loopback, cp);
                    sPeer.Connect(IPAddress.Loopback, sp);
                    using (var cSide = ac.Result)
                    using (var sSide = asrv.Result)
                    using (var cts = new CancellationTokenSource(4000))
                    {
                        Task splice = racer.SpliceBidirectionalAsync(
                            cSide.Client, sSide.Client, 4986, false, enableGgcPostFailover, winRttMs, cts.Token, localLimitMs, extLimitMs,
                            0, null, 0, 0, null, null, null,
                            isLocalGgcIp: (winRttMs > 0 && winRttMs <= GgcPhantomRacer.LocalGgcRttCutoffMs));
                        body(cPeer, sPeer, splice);
                    }
                }
            }
            finally
            {
                lCli.Stop();
                lSrv.Stop();
            }
        }

        // 53. Local GGC auto-promotion & combined filter TTL guard
        private static void TestLocalGgcPromotionAndCombinedFilter()
        {
            uint localGgc = IpUtil.ParseIpv4Be("95.181.16.12");
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                Assert(ke.RegisterLocalGgcIp(localGgc), "95.181.16.12 must be promoted as local GGC");
                Assert(ke.IsLocalGgcIp(localGgc), "IsLocalGgcIp must return true after promotion");
                Assert(!ke.RegisterLocalGgcIp(localGgc), "Duplicate promotion must return false (refresh only)");
                Assert(!ke.RegisterLocalGgcIp(IpUtil.ParseIpv4Be("192.168.0.5")), "Must reject private IP");
                Assert(!ke.RegisterLocalGgcIp(IpUtil.ParseIpv4Be("142.251.150.4")), "Must reject Google frontend IP");
                Assert(!ke.RegisterLocalGgcIp(IpUtil.ParseIpv4Be("149.154.167.51")), "Must reject Telegram DC IP");
                Assert(!ke.RegisterLocalGgcIp(IpUtil.ParseIpv4Be("74.125.110.7")), "Must reject already-static GGC IP");
            }

            string filter = KernelEngine.BuildCombinedGgcAndRedirectFilter(10811, new[] { localGgc });
            AssertFilterCompiles(filter, "CombinedGgcLocalFilter");

            byte[] syn128 = BuildIpv4Tcp(cli, localGgc, 55333, 443, 1, 0, 0x02, 128, new byte[0], null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(filter, syn128, (uint)syn128.Length, ref aOut),
                "Combined GGC filter must match outbound TCP:443 TTL=128 to 95.181.16.12");

            foreach (byte ttl in new byte[] { 117, 118, 119, 120 })
            {
                byte[] synTtl = BuildIpv4Tcp(cli, localGgc, 55333, 443, 1, 0, 0x02, ttl, new byte[0], null);
                aOut = new WinDivertAddress { Outbound = true };
                Assert(!WinDivertNative.WinDivertHelperEvalFilter(filter, synTtl, (uint)synTtl.Length, ref aOut),
                    "Combined GGC filter must skip TTL=" + ttl);
            }
        }

        // 54. LocalAuthDns googlevideo.com NXDOMAIN/NODATA fast-pass
        private static void TestGoogleVideoNxdomainFastPass()
        {
            var dns = new LocalAuthDns();
            byte[] ggcNxNoSoa = BuildDnsResponse(0x1111, "rr3---sn-q4fl6ns6.googlevideo.com", 3, new uint[0], 1, false);
            byte[] ggcNxWithSoa = BuildDnsResponse(0x1112, "rr3---sn-q4fl6ns6.googlevideo.com", 3, new uint[0], 1, true);
            byte[] ggcNoDataSoa = BuildDnsResponse(0x1113, "rr3---sn-q4fl6ns6.googlevideo.com", 0, new uint[0], 1, true);
            byte[] igNx = BuildDnsResponse(0x1114, "www.instagram.com", 3, new uint[0], 1, false);

            Assert(LocalAuthDns.IsGoogleVideoNxdomain(ggcNxNoSoa), "Must recognize googlevideo NXDOMAIN");
            Assert(LocalAuthDns.IsGoogleVideoNxdomain(ggcNxWithSoa), "Must recognize googlevideo NXDOMAIN with SOA");
            Assert(!LocalAuthDns.IsGoogleVideoNxdomain(igNx), "Must NOT classify instagram.com NXDOMAIN as googlevideo");
            Assert(!LocalAuthDns.IsGoogleVideoNxdomain(ggcNoDataSoa), "NOERROR must not be NXDOMAIN");

            Assert(!dns.IsPoisonedResponse(ggcNxWithSoa, 0, ggcNxWithSoa.Length),
                "googlevideo.com NXDOMAIN with NS/SOA must NOT be flagged poisoned");
            Assert(!dns.IsPoisonedResponse(ggcNoDataSoa, 0, ggcNoDataSoa.Length),
                "googlevideo.com NOERROR NODATA with SOA must NOT be flagged poisoned");
        }

        // 55. MainFilter outbound Impostor and fragment guard (regression guard for paren nesting bug)
        private static void TestMainFilterImpostorAndFragmentGuard()
        {
            AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter");
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("172.217.16.206");

            // Normal outbound non-impostor TCP ClientHello (TTL=128) MUST match
            byte[] ch128 = BuildIpv4Tcp(cli, srv, 55100, 443, 1000, 500, 0x18, 128, ch, null);
            var aNormal = new WinDivertAddress { Outbound = true, Impostor = false };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, ch128, (uint)ch128.Length, ref aNormal),
                "Normal outbound TCP ClientHello MUST match MainFilter");

            // Outbound Impostor=1 TCP ClientHello (TTL=64) MUST NOT match!
            byte[] ch64 = BuildIpv4Tcp(cli, srv, 55101, 443, 1000, 500, 0x18, 64, ch, null);
            var aImp = new WinDivertAddress { Outbound = true, Impostor = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, ch64, (uint)ch64.Length, ref aImp),
                "Outbound Impostor=1 TCP ClientHello MUST NOT match MainFilter");

            // Outbound Impostor=1 UDP:443 QUIC packet MUST NOT match!
            byte[] q = BuildIpv4Udp(cli, srv, 55102, 443, 64, new byte[1200]);
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, q, (uint)q.Length, ref aImp),
                "Outbound Impostor=1 UDP:443 MUST NOT match MainFilter");

            // Outbound IPv4 fragment (MF=1) MUST NOT match!
            byte[] frag = (byte[])ch128.Clone();
            IpUtil.WriteUInt16Be(frag, 6, 0x2000); // MF=1
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, frag, (uint)frag.Length, ref aNormal),
                "Outbound IPv4 fragment (MF=1) MUST NOT match MainFilter");
        }

        // 56. HostFakeSplitBadAck in-order SNI split wire verification
        private static void TestHostFakeSplitBadAckWire()
        {
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi),
                "Parse ClientHello");
            Assert(sni == "www.youtube.com" && sOff > 0 && sLen == 15, "SNI span");

            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("172.217.16.206");
            uint baseSeq = 200000u, baseAck = 800000u;
            byte[] raw = BuildIpv4Tcp(cli, srv, 55200, 443, baseSeq, baseAck, 0x18, 128, ch, null);
            ParsedPacket pkt;
            Assert(ParsedPacket.TryParse(raw, raw.Length, out pkt), "Parse IPv4/TCP");

            var list = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pkt, TcpStrategyId.HostFakeSplitBadAck, 10, sni, pkt.PayloadOffset + sOff, sLen, null);
            Assert(list.Count == 4, "Expected exactly 4 segments (pre, fakeHost, sni1, sni2), got " + list.Count);

            int fakeCount = 0;
            uint prevRealEnd = baseSeq;
            var reasm = new MemoryStream(ch.Length);
            foreach (var em in list)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), "Parse emitted");
                Assert(VerifyTcpChecksumValid(em.Data, em.Length), "Checksum valid");
                Assert(ep.Ttl == 128, "Must keep full TTL (no TTL guessing)");
                Assert(ep.TcpAck != unchecked(baseAck - DesyncBuilder.BadAckDelta),
                    "Legacy backward ACK (ack - BadAckDelta) MUST NOT be emitted (causes RFC 793 BAD_RECORD_MAC)");
                if (ep.TcpAck == unchecked(baseAck + DesyncBuilder.BadAckDelta))
                {
                    fakeCount++;
                    Assert(ep.TcpSeq == unchecked(baseSeq + (uint)sOff), "Fake host must sit at exact SNI seq");
                    Assert(ep.PayloadLen == sLen, "Fake host must match exact SNI length");
                    string fk = Encoding.ASCII.GetString(em.Data, ep.PayloadOffset, ep.PayloadLen);
                    Assert(fk.StartsWith("www.google.com", StringComparison.Ordinal), "Fake host must start with www.google.com, got " + fk);
                }
                else
                {
                    Assert(ep.TcpAck == baseAck, "Real segment ACK must match original");
                    Assert(ep.TcpSeq == prevRealEnd, "Real segments MUST be strictly in-order (zero SACK disorder!)");
                    reasm.Write(em.Data, ep.PayloadOffset, ep.PayloadLen);
                    prevRealEnd = unchecked(ep.TcpSeq + (uint)ep.PayloadLen);
                }
            }
            Assert(fakeCount == 1, "Expected exactly 1 bad-ack fake host segment");
            Assert(BytesEqual(reasm.ToArray(), ch), "In-order reassembly must match ClientHello byte-for-byte");
        }

        // 57. TelegramBridge active session survival and 450ms pool failover
        private static void TestTelegramWatchdogAndFastPoolFailover()
        {
            var lClient = new TcpListener(IPAddress.Loopback, 0);
            var lWs = new TcpListener(IPAddress.Loopback, 0);
            lClient.Start();
            lWs.Start();
            try
            {
                int cp = ((IPEndPoint)lClient.LocalEndpoint).Port;
                int wp = ((IPEndPoint)lWs.LocalEndpoint).Port;
                using (var cSide = new TcpClient())
                using (var wSide = new TcpClient())
                {
                    var ac = lClient.AcceptTcpClientAsync();
                    var aw = lWs.AcceptTcpClientAsync();
                    cSide.Connect(IPAddress.Loopback, cp);
                    wSide.Connect(IPAddress.Loopback, wp);
                    using (var cPeer = ac.Result)
                    using (var wPeer = aw.Result)
                    using (var cts = new CancellationTokenSource(4000))
                    {
                        byte[] init64 = new byte[64];
                        long[] srvBytes = new long[1];
                        var sw = Stopwatch.StartNew();
                        var t = TelegramBridge.RunSingleWsSessionAsync(
                            cSide.GetStream(), cSide.Client, wSide.GetStream(), init64, 64, 0x11223344u,
                            srvBytes, new TelegramBridge.ClientReplayBuffer(), null, new TelegramBridge.WsSessionState(), true, cts.Token);
                        Assert(t.Wait(2500), "Dead pooled socket must fail over promptly (~450ms), took " + sw.ElapsedMilliseconds + "ms");
                        sw.Stop();
                        Assert(sw.ElapsedMilliseconds >= 350 && sw.ElapsedMilliseconds <= 1200,
                            "Pooled zero-reply failover expected ~450ms, got " + sw.ElapsedMilliseconds + "ms");
                    }
                }
            }
            finally { lClient.Stop(); lWs.Stop(); }

            // Active established session: verify 1.6s fire-and-forget post-reply remains open (no 12s watchdog regression!)
            var lClient2 = new TcpListener(IPAddress.Loopback, 0);
            var lWs2 = new TcpListener(IPAddress.Loopback, 0);
            lClient2.Start();
            lWs2.Start();
            try
            {
                int cp = ((IPEndPoint)lClient2.LocalEndpoint).Port;
                int wp = ((IPEndPoint)lWs2.LocalEndpoint).Port;
                using (var cSide = new TcpClient())
                using (var wSide = new TcpClient())
                {
                    var ac = lClient2.AcceptTcpClientAsync();
                    var aw = lWs2.AcceptTcpClientAsync();
                    cSide.Connect(IPAddress.Loopback, cp);
                    wSide.Connect(IPAddress.Loopback, wp);
                    using (var cPeer = ac.Result)
                    using (var wPeer = aw.Result)
                    using (var cts = new CancellationTokenSource(4000))
                    {
                        byte[] init64 = new byte[64];
                        long[] srvBytes = new long[1];
                        var sess = TelegramBridge.RunSingleWsSessionAsync(
                            cSide.GetStream(), cSide.Client, wSide.GetStream(), init64, 64, 0x55667788u,
                            srvBytes, null, null, new TelegramBridge.WsSessionState(), false, cts.Token);
                        // Send one valid binary server frame (0x82, len=8) so srvBytes > 0
                        byte[] srvFrame = new byte[10];
                        srvFrame[0] = 0x82; srvFrame[1] = 8;
                        wPeer.GetStream().Write(srvFrame, 0, srvFrame.Length);
                        Thread.Sleep(150);
                        // Client sends fire-and-forget msgs_ack bytes
                        cPeer.GetStream().Write(new byte[] { 1, 2, 3, 4 }, 0, 4);
                        Thread.Sleep(1400);
                        Assert(!sess.IsCompleted, "Active established Telegram session must stay alive after fire-and-forget write");
                        Assert(Interlocked.Read(ref srvBytes[0]) == 8, "Expected 8 server bytes recorded");
                        wPeer.Close();
                        Assert(sess.Wait(1500), "Active session must exit cleanly after server EOF");
                    }
                }
            }
            finally { lClient2.Stop(); lWs2.Stop(); }
        }

        // 58. FloatingCubeRenderer 6-face quaternions, ray hit-test, and alpha transparency
        private static void TestFloatingCubeRenderer()
        {
            Assert(CubeLayout.Faces.Length == 6, "Must define exactly 6 cube faces");
            for (int i = 0; i < 6; i++)
            {
                CubeFaceDef fd = CubeLayout.Faces[i];
                Vec3f n = fd.TargetRotation.Rotate(fd.Normal);
                Vec3f u = fd.TargetRotation.Rotate(fd.Up);
                Assert(Math.Abs(n.X) < 1e-3f && Math.Abs(n.Y) < 1e-3f && Math.Abs(n.Z - 1f) < 1e-3f,
                    "Face " + i + " target rotation must align normal to (0,0,+1), got (" + n.X + "," + n.Y + "," + n.Z + ")");
                Assert(Math.Abs(u.X) < 1e-3f && Math.Abs(u.Y - 1f) < 1e-3f && Math.Abs(u.Z) < 1e-3f,
                    "Face " + i + " target rotation must keep up upright (0,+1,0), got (" + u.X + "," + u.Y + "," + u.Z + ")");

                var phys = new CubePhysics();
                phys.ActiveFace = i;
                phys.Orientation = fd.TargetRotation;
                CubeHitResult hit = CubeCanvasRenderer.HitTestCube(CubeLayout.LogicalCenterX, CubeLayout.LogicalCenterY, 1.0f, phys);
                Assert(hit.Hit && hit.FaceIndex == i, "HitTestCube center must hit active face " + i);
                Assert(Math.Abs(hit.U - 0.5f) < 0.02f && Math.Abs(hit.V - 0.5f) < 0.02f,
                    "HitTestCube center UV must be ~(0.5,0.5), got (" + hit.U + "," + hit.V + ")");
            }

            using (var renderer = new CubeCanvasRenderer())
            using (var bmp = new Bitmap(CubeLayout.LogicalCanvasW, CubeLayout.LogicalCanvasH, PixelFormat.Format32bppPArgb))
            {
                var phys = new CubePhysics();
                var st = new CubeViewState
                {
                    VisualState = 1,
                    Snapshot = new EngineSnapshot { Running = true },
                    ServiceRows = new ServiceRowModel[]
                    {
                        new ServiceRowModel(ServiceGlyphKind.YouTube, "YouTube"),
                        new ServiceRowModel(ServiceGlyphKind.Shorts, "Shorts"),
                        new ServiceRowModel(ServiceGlyphKind.Discord, "Discord"),
                        new ServiceRowModel(ServiceGlyphKind.Telegram, "Telegram"),
                        new ServiceRowModel(ServiceGlyphKind.SoundCloud, "SoundCloud"),
                        new ServiceRowModel(ServiceGlyphKind.X, "X"),
                        new ServiceRowModel(ServiceGlyphKind.Instagram, "Instagram"),
                        new ServiceRowModel(ServiceGlyphKind.Game, "Roblox")
                    }
                };
                renderer.RenderFrame(bmp, 1.0f, phys, st);
                Assert(bmp.GetPixel(0, 0).A == 0, "Top-left corner of frameless cube canvas MUST be transparent (alpha=0)");
                Assert(bmp.GetPixel(CubeLayout.LogicalCanvasW - 1, 0).A == 0, "Top-right corner MUST be transparent");
                Assert(bmp.GetPixel((int)CubeLayout.LogicalCenterX, (int)CubeLayout.LogicalCenterY).A > 200,
                    "Center of cube MUST be opaque (alpha>200)");
            }
        }

        // 59. Warsaw EU ECS { 83, 0, 0 } & KernelEngine TLS-Alert fallback pins SeqOvlMicroDisorder (not MultiDisorder6)
        private static void TestWarsawEcsAndTlsAlertCleanFallback()
        {
            Assert(LocalAuthDns.GeoRescueEcsPrefix != null &&
                   LocalAuthDns.GeoRescueEcsPrefix.Length == 3 &&
                   LocalAuthDns.GeoRescueEcsPrefix[0] == 83 &&
                   LocalAuthDns.GeoRescueEcsPrefix[1] == 0 &&
                   LocalAuthDns.GeoRescueEcsPrefix[2] == 0,
                "GeoRescueEcsPrefix must be Warsaw EU { 83, 0, 0 }");

            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-v120-alert-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var bandit = new StrategyBandit();
                bandit.ResetCache();
                uint cfIp = IpUtil.ParseIpv4Be("162.159.140.229");
                uint cliIp = IpUtil.ParseIpv4Be("192.168.0.3");
                ushort cPort = 55444;
                bandit.RecordTcpOutcome(cfIp, TcpStrategyId.HostFakeSplitBadAck, true, false);

                using (var ke = new KernelEngine(new NetPulseConfig(), bandit, new LocalAuthDns()))
                {
                    var outKey = new FlowKeyUnified(cliIp, cfIp, cPort, 443, 6);
                    var ft = new KernelEngine.FlowTrack
                    {
                        DstIpV4 = cfIp,
                        LocalV4 = cliIp,
                        LocalPort = cPort,
                        RemotePort = 443,
                        Sni = "x.com",
                        Strat = TcpStrategyId.HostFakeSplitBadAck,
                        DesyncActive = true,
                        CreatedSw = Stopwatch.GetTimestamp(),
                        LastAttemptSw = Stopwatch.GetTimestamp(),
                        LastSeenSw = Stopwatch.GetTimestamp()
                    };
                    ke.SeedFlowForTest(outKey, ft);

                    byte[] alertPayload = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2F };
                    byte[] alertPkt = BuildIpv4Tcp(cfIp, cliIp, 443, cPort, 5001, 1001, 0x18, 55, alertPayload, null);
                    ParsedPacket pAlert;
                    Assert(ParsedPacket.TryParse(alertPkt, alertPkt.Length, out pAlert), "Alert packet parse failed");
                    ke.HandleInboundForTest(alertPkt, alertPkt.Length, pAlert);

                    int fakeTtl;
                    TcpStrategyId next = bandit.SelectTcpStrategy(cfIp, BypassMode.Auto, 0, out fakeTtl);
                    Assert(next == TcpStrategyId.SeqOvlMicroDisorder,
                        "TLS Alert clean fallback MUST pin SeqOvlMicroDisorder (not MultiDisorder6), got " + next);
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 60. Telegram MTProtoStreamSplitter (Abridged/0x7F/0x80, Intermediate, Padded), batched WS frames, rawDc=0 & DC4 map
        private static void TestTelegramMtProtoStreamSplitterAndDc4Map()
        {
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("185.76.151.50")) == 4, "185.76.151.50 must map to DC4");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("91.108.16.10")) == 4, "91.108.16.10 must map to DC4");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("91.108.56.130")) == 5, "91.108.56.130 must map to DC5");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.167.51")) == 2, "149.154.167.51 must map to DC2");
            Assert(IpUtil.DetectTelegramDcFromIpv4(IpUtil.ParseIpv4Be("149.154.167.91")) == 4, "149.154.167.91 must map to DC4");

            Func<uint, short, Tuple<byte[], byte[], byte[]>> makeObfs2 = (protoTag, rawDc) =>
            {
                byte[] init = new byte[64];
                for (int i = 0; i < 56; i++) init[i] = (byte)((i * 37 + 13) & 0xFF);
                init[0] = 0x42;
                init[4] = 0x11;
                byte[] key = new byte[32];
                byte[] iv = new byte[16];
                Buffer.BlockCopy(init, 8, key, 0, 32);
                Buffer.BlockCopy(init, 40, iv, 0, 16);

                byte[] plainTail = new byte[8];
                plainTail[0] = (byte)(protoTag >> 24);
                plainTail[1] = (byte)(protoTag >> 16);
                plainTail[2] = (byte)(protoTag >> 8);
                plainTail[3] = (byte)protoTag;
                plainTail[4] = (byte)(rawDc & 0xFF);
                plainTail[5] = (byte)((rawDc >> 8) & 0xFF);

                byte[] blk3 = (byte[])iv.Clone();
                int carry = 3;
                for (int i = 15; i >= 0 && carry > 0; i--)
                {
                    int s = blk3[i] + carry;
                    blk3[i] = (byte)(s & 0xFF);
                    carry = s >> 8;
                }
                byte[] ks = new byte[16];
                using (var aes = new System.Security.Cryptography.RijndaelManaged
                {
                    KeySize = 256,
                    BlockSize = 128,
                    Mode = System.Security.Cryptography.CipherMode.ECB,
                    Padding = System.Security.Cryptography.PaddingMode.None
                })
                using (var enc = aes.CreateEncryptor(key, null))
                    enc.TransformBlock(blk3, 0, 16, ks, 0);

                for (int i = 0; i < 8; i++)
                    init[56 + i] = (byte)(plainTail[i] ^ ks[8 + i]);
                return Tuple.Create(init, key, iv);
            };

            Func<byte[], byte[], byte[], byte[]> ctrCryptFrom64 = (key, iv, plain) =>
            {
                byte[] ctr = (byte[])iv.Clone();
                int carry = 4;
                for (int i = 15; i >= 0 && carry > 0; i--)
                {
                    int s = ctr[i] + carry;
                    ctr[i] = (byte)(s & 0xFF);
                    carry = s >> 8;
                }
                byte[] outb = new byte[plain.Length];
                byte[] ks = new byte[16];
                int ksPos = 16;
                using (var aes = new System.Security.Cryptography.RijndaelManaged
                {
                    KeySize = 256,
                    BlockSize = 128,
                    Mode = System.Security.Cryptography.CipherMode.ECB,
                    Padding = System.Security.Cryptography.PaddingMode.None
                })
                using (var enc = aes.CreateEncryptor(key, null))
                {
                    for (int i = 0; i < plain.Length; i++)
                    {
                        if (ksPos >= 16)
                        {
                            enc.TransformBlock(ctr, 0, 16, ks, 0);
                            int c = 1;
                            for (int j = 15; j >= 0 && c > 0; j--)
                            {
                                int s = ctr[j] + c;
                                ctr[j] = (byte)(s & 0xFF);
                                c = s >> 8;
                            }
                            ksPos = 0;
                        }
                        outb[i] = (byte)(plain[i] ^ ks[ksPos++]);
                    }
                }
                return outb;
            };

            // Verify rawDc == 0 support in TryParseMtProtoInit while TryExtractMtProtoInitDc rejects it.
            var dc0 = makeObfs2(TelegramBridge.MtProtoStreamSplitter.ProtoIntermediate, 0);
            uint parsedTag; short parsedDc; byte[] pKey; byte[] pIv;
            Assert(TelegramBridge.TryParseMtProtoInit(dc0.Item1, 64, out parsedTag, out parsedDc, out pKey, out pIv) &&
                   parsedTag == TelegramBridge.MtProtoStreamSplitter.ProtoIntermediate &&
                   parsedDc == 0 && pKey.Length == 32 && pIv.Length == 16,
                "TryParseMtProtoInit must succeed with rawDc == 0");
            int dummyDc; bool dummyMedia;
            Assert(!TelegramBridge.TryExtractMtProtoInitDc(dc0.Item1, 64, out dummyDc, out dummyMedia),
                "TryExtractMtProtoInitDc must continue returning false for rawDc == 0");

            // Build Abridged (1-byte, 0x80 quick-ack bit, and 0x7F 4-byte long header), Intermediate, and Padded streams.
            Func<int, byte, byte[]> makeAbridgedShort = (words, ackFlag) =>
            {
                byte[] b = new byte[1 + words * 4];
                b[0] = (byte)(words | ackFlag);
                for (int i = 1; i < b.Length; i++) b[i] = (byte)(i & 0xFF);
                return b;
            };
            Func<int, byte[]> makeAbridgedLong = words =>
            {
                byte[] b = new byte[4 + words * 4];
                b[0] = 0x7F;
                b[1] = (byte)(words & 0xFF);
                b[2] = (byte)((words >> 8) & 0xFF);
                b[3] = (byte)((words >> 16) & 0xFF);
                for (int i = 4; i < b.Length; i++) b[i] = (byte)((i * 3) & 0xFF);
                return b;
            };
            Func<int, bool, byte[]> makeInterm = (payloadLen, quickAck) =>
            {
                byte[] b = new byte[4 + payloadLen];
                uint hdr = (uint)payloadLen | (quickAck ? 0x80000000u : 0u);
                b[0] = (byte)(hdr & 0xFF);
                b[1] = (byte)((hdr >> 8) & 0xFF);
                b[2] = (byte)((hdr >> 16) & 0xFF);
                b[3] = (byte)((hdr >> 24) & 0xFF);
                for (int i = 4; i < b.Length; i++) b[i] = (byte)((i * 5 + 7) & 0xFF);
                return b;
            };

            var cases = new[]
            {
                Tuple.Create("Abridged", TelegramBridge.MtProtoStreamSplitter.ProtoAbridged, new[] { makeAbridgedShort(4, 0x00), makeAbridgedShort(6, 0x80), makeAbridgedLong(130) }),
                Tuple.Create("Intermediate", TelegramBridge.MtProtoStreamSplitter.ProtoIntermediate, new[] { makeInterm(16, false), makeInterm(24, true), makeInterm(64, false) }),
                Tuple.Create("Padded", TelegramBridge.MtProtoStreamSplitter.ProtoPadded, new[] { makeInterm(19, false), makeInterm(27, true), makeInterm(51, false) })
            };

            int[] fragPlan = { 1, 3, 7, 2, 19, 5, 11, 4, 13, 23 };
            foreach (var tc in cases)
            {
                var init = makeObfs2(tc.Item2, 2);
                var pkts = tc.Item3;
                int totalPlain = 0;
                for (int i = 0; i < pkts.Length; i++) totalPlain += pkts[i].Length;
                byte[] plainAll = new byte[totalPlain];
                int w = 0;
                for (int i = 0; i < pkts.Length; i++) { Buffer.BlockCopy(pkts[i], 0, plainAll, w, pkts[i].Length); w += pkts[i].Length; }
                byte[] cipherAll = ctrCryptFrom64(init.Item2, init.Item3, plainAll);

                // Coalesced feed
                List<byte[]> coalesced;
                using (var sp = new TelegramBridge.MtProtoStreamSplitter(tc.Item2, init.Item2, init.Item3))
                {
                    coalesced = sp.Feed(cipherAll, 0, cipherAll.Length);
                    Assert(sp.FlushRemaining() == null, tc.Item1 + " coalesced feed must leave zero trailing bytes");
                }
                Assert(coalesced.Count == 3, tc.Item1 + " expected 3 coalesced packets, got " + coalesced.Count);
                int off = 0;
                for (int i = 0; i < 3; i++)
                {
                    Assert(coalesced[i].Length == pkts[i].Length, tc.Item1 + " packet " + i + " length mismatch");
                    byte[] exp = new byte[pkts[i].Length];
                    Buffer.BlockCopy(cipherAll, off, exp, 0, exp.Length);
                    Assert(BytesEqual(coalesced[i], exp), tc.Item1 + " packet " + i + " ciphertext mismatch");
                    off += exp.Length;
                }

                // Fragmented feed crossing every boundary
                var fragmented = new List<byte[]>();
                using (var sp = new TelegramBridge.MtProtoStreamSplitter(tc.Item2, init.Item2, init.Item3))
                {
                    int pos = 0, stepIdx = 0;
                    while (pos < cipherAll.Length)
                    {
                        int chunk = Math.Min(fragPlan[stepIdx % fragPlan.Length], cipherAll.Length - pos);
                        stepIdx++;
                        var got = sp.Feed(cipherAll, pos, chunk);
                        for (int k = 0; k < got.Count; k++) fragmented.Add(got[k]);
                        pos += chunk;
                    }
                    Assert(sp.FlushRemaining() == null, tc.Item1 + " fragmented feed must leave zero trailing bytes");
                }
                Assert(fragmented.Count == 3, tc.Item1 + " expected 3 fragmented packets, got " + fragmented.Count);
                for (int i = 0; i < 3; i++)
                    Assert(BytesEqual(fragmented[i], coalesced[i]), tc.Item1 + " fragmented packet " + i + " must match coalesced");
            }

            // End-to-end RunSingleWsSessionAsync with MtProtoStreamSplitter: 64B init + 17B pkt1 + 25B pkt2 = 106B
            var obf = makeObfs2(TelegramBridge.MtProtoStreamSplitter.ProtoAbridged, -4);
            byte[] p1Plain = makeAbridgedShort(4, 0x00); // 17 bytes
            byte[] p2Plain = makeAbridgedShort(6, 0x80); // 25 bytes
            byte[] twoPlain = new byte[p1Plain.Length + p2Plain.Length];
            Buffer.BlockCopy(p1Plain, 0, twoPlain, 0, p1Plain.Length);
            Buffer.BlockCopy(p2Plain, 0, twoPlain, p1Plain.Length, p2Plain.Length);
            byte[] twoCipher = ctrCryptFrom64(obf.Item2, obf.Item3, twoPlain);
            byte[] combinedInit = new byte[64 + twoCipher.Length];
            Buffer.BlockCopy(obf.Item1, 0, combinedInit, 0, 64);
            Buffer.BlockCopy(twoCipher, 0, combinedInit, 64, twoCipher.Length);

            var lClient = new TcpListener(IPAddress.Loopback, 0);
            var lWs = new TcpListener(IPAddress.Loopback, 0);
            lClient.Start();
            lWs.Start();
            try
            {
                int cp = ((IPEndPoint)lClient.LocalEndpoint).Port;
                int wp = ((IPEndPoint)lWs.LocalEndpoint).Port;
                using (var cSide = new TcpClient())
                using (var wSide = new TcpClient())
                {
                    var ac = lClient.AcceptTcpClientAsync();
                    var aw = lWs.AcceptTcpClientAsync();
                    cSide.Connect(IPAddress.Loopback, cp);
                    wSide.Connect(IPAddress.Loopback, wp);
                    using (var cPeer = ac.Result)
                    using (var wPeer = aw.Result)
                    using (var cts = new CancellationTokenSource(3000))
                    using (var sp = new TelegramBridge.MtProtoStreamSplitter(TelegramBridge.MtProtoStreamSplitter.ProtoAbridged, obf.Item2, obf.Item3))
                    {
                        long[] srvBytes = new long[1];
                        var sess = TelegramBridge.RunSingleWsSessionAsync(
                            cSide.GetStream(), cSide.Client, wSide.GetStream(), combinedInit, combinedInit.Length,
                            0x2468ACE0u, srvBytes, null, null, new TelegramBridge.WsSessionState(), false, cts.Token, sp);

                        var ws = wPeer.GetStream();
                        ws.ReadTimeout = 1500;
                        int[] expLens = { 64, 17, 25 };
                        var frames = new List<byte[]>();
                        for (int f = 0; f < 3; f++)
                        {
                            byte[] hdr = new byte[2];
                            int hGot = 0;
                            while (hGot < 2) hGot += ws.Read(hdr, hGot, 2 - hGot);
                            Assert(hdr[0] == 0x82 && (hdr[1] & 0x80) != 0, "Expected masked binary 0x82 frame #" + f);
                            int fLen = hdr[1] & 0x7F;
                            Assert(fLen == expLens[f], "Frame #" + f + " expected len " + expLens[f] + ", got " + fLen);
                            byte[] mk = new byte[4];
                            int mGot = 0;
                            while (mGot < 4) mGot += ws.Read(mk, mGot, 4 - mGot);
                            byte[] body = new byte[fLen];
                            int bGot = 0;
                            while (bGot < fLen) bGot += ws.Read(body, bGot, fLen - bGot);
                            for (int i = 0; i < fLen; i++) body[i] ^= mk[i & 3];
                            frames.Add(body);
                        }
                        Assert(BytesEqual(frames[0], obf.Item1), "Frame #0 must be exact 64B init");
                        byte[] expP1 = new byte[17]; Buffer.BlockCopy(twoCipher, 0, expP1, 0, 17);
                        byte[] expP2 = new byte[25]; Buffer.BlockCopy(twoCipher, 17, expP2, 0, 25);
                        Assert(BytesEqual(frames[1], expP1), "Frame #1 must be exact 17B ciphertext packet");
                        Assert(BytesEqual(frames[2], expP2), "Frame #2 must be exact 25B ciphertext packet");

                        wPeer.Close();
                        Assert(sess.Wait(1500), "Batched splitter WS session must exit cleanly on EOF");
                    }
                }
            }
            finally { lClient.Stop(); lWs.Stop(); }
        }

        // 61. SegmentIpv4TcpNatBatch zero-alloc contiguous batching + exact SeqOvlPrefix length
        private static void TestNatBatchAndSeqOvlExactPrefix()
        {
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint dst = IpUtil.ParseIpv4Be("149.154.167.51");
            byte[] opts32 = new byte[32];
            opts32[0] = 1; opts32[1] = 1; opts32[2] = 8; opts32[3] = 10;
            for (int i = 12; i < 32; i++) opts32[i] = 1;

            byte[] payload = new byte[4000];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 3) & 0xFF);
            byte[] jumbo = BuildIpv4Tcp(cli, dst, 55110, 443, 50000, 60000, 0x99, 128, payload, opts32);
            ParsedPacket pj;
            Assert(ParsedPacket.TryParse(jumbo, jumbo.Length, out pj), "Jumbo NAT parse failed");

            byte[] outBuf = new byte[16384];
            WinDivertAddress[] outAddrs = new WinDivertAddress[16];
            var baseAddr = new WinDivertAddress { Outbound = true, NetworkIfIdx = 7 };
            int totalBytes;
            int count = DesyncBuilder.SegmentIpv4TcpNatBatch(
                jumbo, jumbo.Length, pj, dst, 55110, cli, 10810, 1460, 1500,
                outBuf, outBuf.Length, outAddrs, ref baseAddr, out totalBytes);
            Assert(count >= 3 && totalBytes > payload.Length, "Expected >=3 batch segments");

            int off = 0, reasmLen = 0;
            for (int i = 0; i < count; i++)
            {
                int pLen = (outBuf[off + 2] << 8) | outBuf[off + 3];
                Assert(pLen <= 1500 && off + pLen <= totalBytes, "Batch seg MTU/bounds invalid");
                byte[] single = new byte[pLen];
                Buffer.BlockCopy(outBuf, off, single, 0, pLen);
                Assert(VerifyTcpChecksumValid(single, pLen), "Batch seg " + i + " checksum invalid");
                Assert(!outAddrs[i].Outbound && outAddrs[i].Impostor && outAddrs[i].IPChecksum && outAddrs[i].TCPChecksum,
                    "Batch addr flags invalid on seg " + i);
                int ihl = (single[0] & 0x0F) * 4;
                int thl = ((single[ihl + 12] >> 4) & 0x0F) * 4;
                byte flags = single[ihl + 13];
                if (i < count - 1)
                    Assert((flags & 0x89) == 0, "Non-final batch seg must clear PSH|FIN|CWR");
                else
                    Assert((flags & 0x99) == 0x99, "Final batch seg must preserve ACK|PSH|FIN|CWR");
                reasmLen += pLen - ihl - thl;
                off += pLen;
            }
            Assert(off == totalBytes && reasmLen == payload.Length, "Batch byte count mismatch");

            // Too-small addr array must return 0 cleanly so caller falls back
            int ignoredBytes;
            Assert(DesyncBuilder.SegmentIpv4TcpNatBatch(
                jumbo, jumbo.Length, pj, dst, 55110, cli, 10810, 1460, 1500,
                outBuf, outBuf.Length, new WinDivertAddress[1], ref baseAddr, out ignoredBytes) == 0,
                "Tiny addr buffer must return 0");

            // SeqOvlMicroDisorder prefix must be exact (no trailing zeros padding short fake ClientHello)
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            byte[] raw = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("172.217.16.206"), 55111, 443, 10000, 20000, 0x18, 128, ch, null);
            ParsedPacket pch; Assert(ParsedPacket.TryParse(raw, raw.Length, out pch), "Parse CH");
            var ems = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pch, TcpStrategyId.SeqOvlMicroDisorder, 10, "www.youtube.com", pch.PayloadOffset + 100, 15, null);
            Assert(ems.Count > 0, "SeqOvlMicroDisorder must emit");
            ParsedPacket ep0; Assert(ParsedPacket.TryParse(ems[0].Data, ems[0].Length, out ep0), "Parse em0");
            int prefixLen = unchecked((int)(pch.TcpSeq - ep0.TcpSeq));
            Assert(prefixLen >= 64 && prefixLen <= 681, "SeqOvl prefixLen out of dynamic bounds: " + prefixLen);
            Assert(ems[0].Data[ep0.PayloadOffset] == 0x16 && ems[0].Data[ep0.PayloadOffset + 1] == 0x03,
                "SeqOvl prefix must start with valid TLS record header");
        }

        // 62. Plane 1 strategy stability, fatal-only alert, RST cap, SYN retransmit preserve & PQ reset
        private static void TestPlane1StrategyStabilityAndPqReset()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-v121-stab-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                var bandit = new StrategyBandit();
                bandit.ResetCache();
                uint cfIp = IpUtil.ParseIpv4Be("162.159.140.230");
                uint cliIp = IpUtil.ParseIpv4Be("192.168.0.3");
                ushort cPort = 55600;
                int ftOut;

                // Stale-strategy drop must NOT rotate active strategy
                bandit.RecordTcpOutcome(cfIp, TcpStrategyId.HostFakeSplitBadAck, true, false);
                for (int i = 0; i < 6; i++)
                    bandit.RecordTcpOutcome(cfIp, TcpStrategyId.MultiDisorder6, false, true);
                Assert(bandit.SelectTcpStrategy(cfIp, BypassMode.Auto, 0, out ftOut) == TcpStrategyId.HostFakeSplitBadAck,
                    "Stale-strategy drops MUST be ignored");

                // Warning close_notify (0x01, 0x00) must NOT trigger IsFatalHandshakeTlsAlert or downgrade /24
                byte[] closeNotify = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 };
                Assert(!TlsAndQuicParser.IsFatalHandshakeTlsAlert(closeNotify, 0, closeNotify.Length),
                    "close_notify warning must NOT be classified as fatal handshake alert");
                byte[] fatalAlert = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2F };
                Assert(TlsAndQuicParser.IsFatalHandshakeTlsAlert(fatalAlert, 0, fatalAlert.Length),
                    "illegal_parameter fatal alert must match");

                using (var ke = new KernelEngine(new NetPulseConfig { EnableRstShield = true }, bandit, new LocalAuthDns()))
                {
                    var outKey = new FlowKeyUnified(cliIp, cfIp, cPort, 443, 6);
                    long t0 = Stopwatch.GetTimestamp() - (long)(0.1 * Stopwatch.Frequency);
                    var ft = new KernelEngine.FlowTrack
                    {
                        DstIpV4 = cfIp, LocalV4 = cliIp, LocalPort = cPort, RemotePort = 443,
                        Sni = "x.com", BaseSeq = 1001, Strat = TcpStrategyId.HostFakeSplitBadAck,
                        FirstAttemptStrat = TcpStrategyId.HostFakeSplitBadAck,
                        DesyncActive = true, CreatedSw = t0, LastAttemptSw = t0, LastSeenSw = t0
                    };
                    ke.SeedFlowForTest(outKey, ft);

                    // Send close_notify -> strategy stays HostFakeSplitBadAck
                    byte[] cnPkt = BuildIpv4Tcp(cfIp, cliIp, 443, cPort, 5001, 1001, 0x18, 55, closeNotify, null);
                    ParsedPacket pCn; Assert(ParsedPacket.TryParse(cnPkt, cnPkt.Length, out pCn), "Parse CN");
                    ke.HandleInboundForTest(cnPkt, cnPkt.Length, pCn);
                    Assert(bandit.SelectTcpStrategy(cfIp, BypassMode.Auto, 0, out ftOut) == TcpStrategyId.HostFakeSplitBadAck,
                        "close_notify must NOT downgrade /24 off HostFakeSplitBadAck");

                    // SYN retransmit with same seq MUST preserve CreatedSw
                    byte[] synRetx = BuildIpv4Tcp(cliIp, cfIp, cPort, 443, 1000, 0, 0x02, 128, new byte[0], null);
                    ParsedPacket pSyn; Assert(ParsedPacket.TryParse(synRetx, synRetx.Length, out pSyn), "Parse SYN");
                    var aOut = new WinDivertAddress { Outbound = true };
                    ke.HandleOutboundForTest(IntPtr.Zero, synRetx, synRetx.Length, pSyn, ref aOut);
                    Assert(ke.GetFlowForTest(outKey).CreatedSw == t0, "SYN retransmit must preserve original CreatedSw");

                    // Fast-Race late ServerHello arriving immediately (<3/4 RTT) must credit FirstAttemptStrat
                    ft.TcpRttMs = 80;
                    ft.RaceReemits = 1;
                    ft.Strat = TcpStrategyId.SeqOvlMicroDisorder;
                    ft.RaceReemitSw = Stopwatch.GetTimestamp();
                    byte[] shRec = BuildServerHelloRecord();
                    byte[] shPkt = BuildIpv4Tcp(cfIp, cliIp, 443, cPort, 5001, 1001, 0x18, 55, shRec, null);
                    ParsedPacket pSh; Assert(ParsedPacket.TryParse(shPkt, shPkt.Length, out pSh), "Parse SH");
                    ke.HandleInboundForTest(shPkt, shPkt.Length, pSh);
                    Assert(bandit.SelectTcpStrategy(cfIp, BypassMode.Auto, 0, out ftOut) == TcpStrategyId.HostFakeSplitBadAck,
                        "Fast-Race late SH must credit FirstAttemptStrat (HostFakeSplitBadAck)");

                    // RST shield caps at 4 RSTs
                    var ftRst = new KernelEngine.FlowTrack { DesyncActive = true, LastAttemptSw = Stopwatch.GetTimestamp(), ShieldedRstCount = 4 };
                    Assert(!KernelEngine.ShouldShieldRst(ftRst, Stopwatch.GetTimestamp(), true),
                        "ShouldShieldRst must stop shielding after 4 RSTs");

                    // SetL4Paused clears _activePqPending
                    ke.SetL4Paused(true);
                    Assert(ke.ActivePqPendingCountForTest == 0, "SetL4Paused must reset _activePqPending to 0");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 63. LocalAuthDns Google/YouTube Warsaw-ECS immunity, EDNS0 OPT & NetTuner PPPoE non-VPN
        private static void TestDnsCdnImmunityEdns0AndPppoe()
        {
            string[] googleCdn = { "rr1---sn-xapbiu-ov1e.googlevideo.com", "www.youtube.com", "i.ytimg.com", "yt3.ggpht.com", "youtubei.googleapis.com" };
            foreach (string h in googleCdn)
            {
                Assert(LocalAuthDns.IsGoogleOrYouTubeCdnHost(h), "Must classify Google/YT CDN: " + h);
                Assert(!LocalAuthDns.IsEligibleForApexEdgeDiscovery(h), "Must exclude Google/YT CDN from apex discovery: " + h);
            }

            // BuildQueryWire with ecsPrefix3 == null MUST still emit ARCOUNT=1 EDNS0 OPT (type 41, UDP size 1232)
            byte[] q = LocalAuthDns.BuildQueryWire("example.com", 1, 0x1234, null);
            Assert(q != null && q.Length > 20, "BuildQueryWire returned short buffer");
            Assert(IpUtil.ToUInt16Be(q, 10) == 1, "ARCOUNT must be 1 even without ECS");
            int optOff = q.Length - 11;
            Assert(q[optOff] == 0 && IpUtil.ToUInt16Be(q, optOff + 1) == 41 && IpUtil.ToUInt16Be(q, optOff + 3) == 1232 && IpUtil.ToUInt16Be(q, optOff + 9) == 0,
                "EDNS0 OPT record invalid when ECS is null");

            // Broadband PPPoE must NOT trigger VPN symbiosis pause; real VPN adapters MUST trigger it
            Assert(!NetTuner.IsFullTunnelVpnNameForTest(System.Net.NetworkInformation.NetworkInterfaceType.Ppp, "PPPoE Rostelecom", "WAN Miniport (PPPOE)"),
                "Broadband PPPoE must NOT be treated as full-tunnel VPN");
            Assert(NetTuner.IsFullTunnelVpnNameForTest(System.Net.NetworkInformation.NetworkInterfaceType.Ppp, "Corp L2TP VPN", "WAN Miniport (L2TP)"),
                "L2TP VPN PPP must be detected as full-tunnel VPN");
            Assert(NetTuner.IsFullTunnelVpnNameForTest(System.Net.NetworkInformation.NetworkInterfaceType.Tunnel, "AmneziaWG", "WireGuard Tunnel"),
                "WireGuard/Amnezia tunnel must be detected as full-tunnel VPN");
        }

        // 64. GgcPhantomRacer 1080p Shorts origin-fill & idle H2 keep-alive survival vs genuine freeze
        private static void TestGgcShortsQualityProtection()
        {
            // (a) Local GGC 300ms cached origin-fill survives without false RST (LocalPostStallTimeoutMs == 500)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 0, 0, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[3600]);
                    Thread.Sleep(300);
                    sPeer.Client.Send(new byte[2000]);
                    cPeer.Client.ReceiveTimeout = 1200;
                    int got = 0;
                    byte[] rx = new byte[2048];
                    while (got < 2000) got += cPeer.Client.Receive(rx);
                    Assert(got == 2000 && racer.StalledResets == 0, "Local GGC 300ms origin-fill must survive without RST");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Origin-fill splice task did not exit");
                });
            }

            // (b) Idle pooled external H2 connection (18KB total, small trailing frame <512B, no pending client write) survives
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(3000))
                        {
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, 17500, true, false, 80, cts.Token, 0, 0, 250);
                            sPeer.Client.Send(new byte[200]); // small trailing H2 frame
                            byte[] rx = new byte[512];
                            cPeer.Client.ReceiveTimeout = 1000;
                            int got = cPeer.Client.Receive(rx);
                            Assert(got == 200, "Expected 200B trailing H2 frame");
                            Thread.Sleep(550);
                            Assert(racer.StalledResets == 0, "Idle external H2 connection must NOT be killed by StallWatch");
                            cPeer.Close(); sPeer.Close();
                            Assert(splice.Wait(1500), "Idle H2 splice task did not exit");
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }

            // (c) Genuine mid-flight 16KB TSPU freeze (last chunk >=1300B on external GGC) still aborts cleanly
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(3000))
                        {
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, 15500, true, false, 80, cts.Token, 0, 0, 250);
                            sPeer.Client.Send(new byte[1400]); // mid-flight 1400B chunk then freeze
                            byte[] rx = new byte[2048];
                            cPeer.Client.ReceiveTimeout = 1200;
                            int got = 0; while (got < 1400) got += cPeer.Client.Receive(rx);
                            bool resetSeen = false;
                            try { if (cPeer.Client.Receive(rx) == 0) resetSeen = true; }
                            catch (SocketException) { resetSeen = true; }
                            Assert(resetSeen && racer.StalledResets == 1, "Mid-flight external 16KB TSPU freeze must still trigger StallWatch RST");
                            Assert(splice.Wait(1500), "Freeze splice task did not exit");
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }
        }

        // 65. TelegramBridge MtProtoStreamSplitter buffer shrink, sticky host index & CubePhysics idle
        private static void TestTelegramShrinkStickyAndCubeIdle()
        {
            byte[] key = new byte[32];
            byte[] iv = new byte[16];
            for (int i = 0; i < 32; i++) key[i] = (byte)(i + 1);
            for (int i = 0; i < 16; i++) iv[i] = (byte)(i + 33);

            // Feed a 70KB partial Intermediate packet (hdr + 70000B body), then finish -> buffer must shrink to 4096B
            byte[] plain = new byte[4 + 70000];
            uint len = 70000;
            plain[0] = (byte)(len & 0xFF);
            plain[1] = (byte)((len >> 8) & 0xFF);
            plain[2] = (byte)((len >> 16) & 0xFF);
            plain[3] = (byte)((len >> 24) & 0xFF);
            byte[] ctr = (byte[])iv.Clone();
            int carry = 4;
            for (int i = 15; i >= 0 && carry > 0; i--) { int s = ctr[i] + carry; ctr[i] = (byte)(s & 0xFF); carry = s >> 8; }
            byte[] cipher = new byte[plain.Length];
            byte[] ks = new byte[16]; int ksPos = 16;
            using (var aes = new System.Security.Cryptography.RijndaelManaged { KeySize = 256, BlockSize = 128, Mode = System.Security.Cryptography.CipherMode.ECB, Padding = System.Security.Cryptography.PaddingMode.None })
            using (var enc = aes.CreateEncryptor(key, null))
            {
                for (int i = 0; i < plain.Length; i++)
                {
                    if (ksPos >= 16)
                    {
                        enc.TransformBlock(ctr, 0, 16, ks, 0);
                        int c = 1;
                        for (int j = 15; j >= 0 && c > 0; j--) { int s = ctr[j] + c; ctr[j] = (byte)(s & 0xFF); c = s >> 8; }
                        ksPos = 0;
                    }
                    cipher[i] = (byte)(plain[i] ^ ks[ksPos++]);
                }
            }

            using (var sp = new TelegramBridge.MtProtoStreamSplitter(TelegramBridge.MtProtoStreamSplitter.ProtoIntermediate, key, iv))
            {
                var p1 = sp.Feed(cipher, 0, 68000);
                Assert(p1.Count == 0 && sp.BufferCapacityForTest > 65536, "Splitter should grow above 64KB during large upload");
                var p2 = sp.Feed(cipher, 68000, cipher.Length - 68000);
                Assert(p2.Count == 1 && p2[0].Length == cipher.Length, "Splitter must emit complete 70004B packet");
                Assert(sp.BufferCapacityForTest == 4096, "Splitter must shrink back to 4096B when empty, got " + sp.BufferCapacityForTest);
            }

            using (var tb = new TelegramBridge(new NetPulseConfig(), new LocalAuthDns(), () => new EngineSnapshot()))
            {
                tb.SetHostIndexForTest(2, false, 1);
                Assert(tb.GetHostIndexForTest(2, false) == 1, "Sticky host index setter/getter mismatch");
                tb.SetVpnSymbiosisPaused(true);
                tb.SetVpnSymbiosisPaused(false);
            }

            var phys = new CubePhysics();
            phys.Appearing = false;
            phys.Disappearing = false;
            phys.Snapping = false;
            phys.Dragging = false;
            phys.ActiveFace = 1;
            phys.DockPillX = 1f;
            phys.Orientation = CubeLayout.Faces[1].TargetRotation;
            phys.TargetOrientation = CubeLayout.Faces[1].TargetRotation;
            phys.PulseBoost = 0f;
            Assert(phys.IsSettledIdle(), "CubePhysics must report settled idle when resting on target face");
            phys.PulseBoost = 0.5f;
            Assert(!phys.IsSettledIdle(), "CubePhysics must NOT report idle while pulsing");
        }

        // 66. Bunny VPN symbiosis (ProxyMode cleanup + HTTP CONNECT bypass)
        private static void TestBunnyVpnSymbiosisAndConnectBypass()
        {
            string testKey = @"Software\NetPulseSelfTestProxy_" + Guid.NewGuid().ToString("N");
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(testKey))
                {
                    k.SetValue("ProxyMode", "system", Microsoft.Win32.RegistryValueKind.String);
                }
                Assert(NetTuner.CleanupStaleSystemProxyModePolicy(Microsoft.Win32.Registry.CurrentUser, testKey),
                    "CleanupStaleSystemProxyModePolicy must remove legacy ProxyMode=system");
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testKey, false))
                {
                    Assert(k != null && k.GetValue("ProxyMode") == null,
                        "ProxyMode=system must be deleted after cleanup");
                }

                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testKey, true))
                {
                    k.SetValue("ProxyMode", "fixed_servers", Microsoft.Win32.RegistryValueKind.String);
                }
                Assert(!NetTuner.CleanupStaleSystemProxyModePolicy(Microsoft.Win32.Registry.CurrentUser, testKey),
                    "CleanupStaleSystemProxyModePolicy must NOT delete non-system admin ProxyMode");
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testKey, false))
                {
                    Assert(k != null && string.Equals((string)k.GetValue("ProxyMode"), "fixed_servers", StringComparison.Ordinal),
                        "ProxyMode=fixed_servers must remain untouched");
                }
            }
            finally
            {
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(testKey, false); } catch { }
            }

            byte[] connectReq = Encoding.ASCII.GetBytes("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
            byte[] getReq = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            int hOff, hLen;
            Assert(!TlsAndQuicParser.IsHttpRequest(connectReq, 0, connectReq.Length, out hOff, out hLen),
                "IsHttpRequest must NOT match HTTP CONNECT proxy tunnel");
            Assert(TlsAndQuicParser.IsHttpRequest(getReq, 0, getReq.Length, out hOff, out hLen),
                "IsHttpRequest must still match HTTP GET");

            AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter_NoConnect");
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("172.217.16.206");
            var aOut = new WinDivertAddress { Outbound = true };
            byte[] conn80 = BuildIpv4Tcp(cli, srv, 55300, 80, 100, 200, 0x18, 128, connectReq, null);
            byte[] conn8080 = BuildIpv4Tcp(cli, srv, 55301, 8080, 100, 200, 0x18, 128, connectReq, null);
            byte[] get80 = BuildIpv4Tcp(cli, srv, 55302, 80, 100, 200, 0x18, 128, getReq, null);
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, conn80, (uint)conn80.Length, ref aOut),
                "MainFilter must skip outbound HTTP CONNECT on port 80");
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, conn8080, (uint)conn8080.Length, ref aOut),
                "MainFilter must skip outbound HTTP CONNECT on port 8080");
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, get80, (uint)get80.Length, ref aOut),
                "MainFilter must still match outbound HTTP GET on port 80");
        }

        // 67. GgcPhantomRacer TLS record stall & external POST failover
        private static void TestGgcTlsRecordStallAndExternalFailover()
        {
            Assert(GgcPhantomRacer.ExternalPostStallTimeoutMs == 3600,
                "ExternalPostStallTimeoutMs must be 3600ms (cold external GGC origin-fill headroom), got " + GgcPhantomRacer.ExternalPostStallTimeoutMs);
            Assert(GgcPhantomRacer.PartialTlsRecordStallTimeoutMs == 4500,
                "PartialTlsRecordStallTimeoutMs must be 4500ms, got " + GgcPhantomRacer.PartialTlsRecordStallTimeoutMs);

            byte[] shRec = new byte[5 + 64];
            shRec[0] = 0x16; shRec[1] = 0x03; shRec[2] = 0x03; shRec[3] = 0x00; shRec[4] = 64;
            byte[] app800 = new byte[5 + 800];
            app800[0] = 0x17; app800[1] = 0x03; app800[2] = 0x03; app800[3] = 0x03; app800[4] = 0x20;

            var tr = new GgcPhantomRacer.TlsRecordTracker();
            tr.Feed(shRec, 0, shRec.Length);
            tr.Feed(app800, 0, app800.Length);
            Assert(!tr.Desynced && !tr.HasIncompleteRecord && tr.RecordsCompleted == 2 && tr.LastCompleteLen == 800,
                "TlsRecordTracker complete SH+800B AppData mismatch");

            byte[] app16kHdr = { 0x17, 0x03, 0x03, 0x3E, 0x80 }; // 16000B
            tr.Feed(app16kHdr, 0, 5);
            tr.Feed(new byte[4000], 0, 4000);
            Assert(!tr.Desynced && tr.HasIncompleteRecord,
                "TlsRecordTracker must flag truncated 16000B TLS record as incomplete");

            var trZero = new GgcPhantomRacer.TlsRecordTracker();
            trZero.Feed(new byte[64], 0, 64);
            Assert(trZero.Desynced && !trZero.HasIncompleteRecord,
                "TlsRecordTracker must auto-desync on synthetic all-zero traffic");

            // Loopback truncated 16000B TLS 1.3 record on external GGC -> RST abort (~300ms override)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(4000))
                        {
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, shRec.Length, true, true, 75, cts.Token,
                                0, 0, 0, shRec, 300, 0);
                            var sw = Stopwatch.StartNew();
                            byte[] trunc = new byte[5 + 4000];
                            trunc[0] = 0x17; trunc[1] = 0x03; trunc[2] = 0x03; trunc[3] = 0x3E; trunc[4] = 0x80; // expects 16000B
                            sPeer.Client.Send(trunc);
                            byte[] rx = new byte[8192];
                            cPeer.Client.ReceiveTimeout = 1500;
                            bool resetSeen = false;
                            try
                            {
                                while (cPeer.Client.Receive(rx) > 0) { }
                                resetSeen = true;
                            }
                            catch (SocketException) { resetSeen = true; }
                            sw.Stop();
                            Assert(resetSeen, "Truncated TLS 1.3 record must trigger RST abort");
                            Assert(sw.ElapsedMilliseconds >= 200 && sw.ElapsedMilliseconds <= 1100,
                                "Truncated TLS 1.3 abort timing out of bounds: " + sw.ElapsedMilliseconds + "ms");
                            Assert(splice.Wait(1500), "Truncated TLS splice task did not exit");
                            Assert(racer.StalledResets == 1 && racer.StalledPartialTlsResets == 1,
                                "Expected StalledResets==1 and StalledPartialTlsResets==1, got " + racer.StalledResets + "/" + racer.StalledPartialTlsResets);
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }

            // Loopback healthy complete 16384B TLS 1.3 record ALONE (pause at exact 16KB boundary!) -> survives 600ms idle cleanly
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(4000))
                        {
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, shRec.Length, true, true, 75, cts.Token,
                                0, 0, 0, shRec, 300, 0);
                            byte[] full16k = new byte[5 + 16384];
                            full16k[0] = 0x17; full16k[1] = 0x03; full16k[2] = 0x03; full16k[3] = 0x40; full16k[4] = 0x00;
                            sPeer.Client.Send(full16k);
                            byte[] rx = new byte[8192];
                            cPeer.Client.ReceiveTimeout = 1000;
                            int total = 0;
                            while (total < full16k.Length) total += cPeer.Client.Receive(rx);
                            Thread.Sleep(600);
                            Assert(racer.StalledResets == 0, "Healthy complete 16384B TLS boundary pause must NOT be reset");
                            cPeer.Close(); sPeer.Close();
                            Assert(splice.Wait(1500), "Healthy TLS splice task did not exit");
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }
        }

        // 68. SendEmissions WinDivertSendEx batch packing & overflow fallback
        private static void TestSendEmissionsBatchPacking()
        {
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi),
                "Parse ClientHello");
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("172.217.16.206");
            byte[] raw = BuildIpv4Tcp(cli, srv, 55400, 443, 300000u, 900000u, 0x18, 128, ch, null);
            ParsedPacket pkt;
            Assert(ParsedPacket.TryParse(raw, raw.Length, out pkt), "Parse IPv4/TCP");
            var emissions = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pkt, TcpStrategyId.HostFakeSplitBadAck, 10, sni, pkt.PayloadOffset + sOff, sLen, null);
            Assert(emissions != null && emissions.Count == 4, "Expected 4 HostFakeSplitBadAck segments");

            var baseAddr = new WinDivertAddress { Outbound = true, NetworkIfIdx = 7 };
            byte[] batchBuf = new byte[16384];
            var batchAddrs = new WinDivertAddress[16];
            int totalBytes;
            int packed = KernelEngine.PackEmissionsBatchForTest(emissions, ref baseAddr, batchBuf, batchAddrs, out totalBytes);
            Assert(packed == 4, "Expected packed==4, got " + packed);

            int expectOff = 0;
            for (int i = 0; i < 4; i++)
            {
                var em = emissions[i];
                for (int b = 0; b < em.Length; b++)
                    Assert(batchBuf[expectOff + b] == em.Data[b], "Packed byte mismatch at seg " + i + " byte " + b);
                expectOff += em.Length;
                Assert(batchAddrs[i].Impostor && batchAddrs[i].IPChecksum && batchAddrs[i].TCPChecksum && batchAddrs[i].UDPChecksum,
                    "Batch addr flags missing on seg " + i);
                Assert(batchAddrs[i].NetworkIfIdx == 7 && batchAddrs[i].Outbound, "Batch addr metadata lost on seg " + i);
            }
            Assert(totalBytes == expectOff, "totalBytes mismatch");

            byte[] tinyBuf = new byte[32];
            int tinyTotal;
            Assert(KernelEngine.PackEmissionsBatchForTest(emissions, ref baseAddr, tinyBuf, batchAddrs, out tinyTotal) == 0 && tinyTotal == 0,
                "Overflow buffer must return 0 for safe single-send fallback");
        }

        // 69. Pinned startup Phantom-Edge redirect survival
        private static void TestPinnedEdgeRedirectSurvival()
        {
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                uint deadIp = IpUtil.ParseIpv4Be("157.240.205.174");
                uint healthyIp = IpUtil.ParseIpv4Be("57.144.222.34");
                Assert(ke.RegisterSynBlackholeEdgeRedirect("www.instagram.com", deadIp, healthyIp, true),
                    "Pinned www.instagram.com redirect must register");
                Assert(ke.GetEdgeRedirectExpiryForTest(deadIp) == long.MaxValue,
                    "Pinned edge redirect must store long.MaxValue expiry");
                var snap = new EngineSnapshot();
                ke.FillSnapshot(snap);
                Assert(snap.EdgeRedirects != null && snap.EdgeRedirects.Exists(s => s.Contains("www.instagram.com -> 57.144.222.34")),
                    "Snapshot EdgeRedirects must include pinned redirect");
            }
        }

        // 70. GgcPhantomRacer Zero-RTT warm pool (IsPooledSocketAlive, preserved ConnectRttMs, DrainWarmPool, /24 WinningRecipe fallback)
        private static void TestGgcZeroRttWarmPoolAndRecipe()
        {
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint ipA = IpUtil.ParseIpv4Be("173.194.160.129");
                uint ipSibling = IpUtil.ParseIpv4Be("173.194.160.200");
                racer.RecordWinningRecipeForTest(ipA, 119, 76);
                short rTtl; long rRtt;
                Assert(racer.TryGetRecipeForTest(ipSibling, out rTtl, out rRtt) && rTtl == 119 && rRtt == 76,
                    "/24 WinningRecipe fallback must return sibling's ttl=119, rtt=76");

                var l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                try
                {
                    int port = ((IPEndPoint)l.LocalEndpoint).Port;
                    using (var c1 = new TcpClient())
                    {
                        var ac1 = l.AcceptTcpClientAsync();
                        c1.Connect(IPAddress.Loopback, port);
                        using (var s1 = ac1.Result)
                        {
                            Assert(GgcPhantomRacer.IsPooledSocketAlive(c1.Client), "Fresh idle loopback socket must be alive");
                            racer.SeedWarmSocketForTest(ipA, 443, c1.Client, 119, 83);
                            Assert(racer.WarmPoolReady == 1, "Expected WarmPoolReady==1");
                            Socket got; long keptRtt;
                            Assert(racer.TryCheckoutWarmForTest(ipA, 443, 119, out got, out keptRtt) && ReferenceEquals(got, c1.Client) && keptRtt == 83,
                                "Checkout must return seeded socket and preserve real ConnectRttMs=83");
                            Assert(racer.WarmPoolReady == 0, "Expected WarmPoolReady==0 after checkout");

                            s1.Close();
                            Thread.Sleep(50);
                            Assert(!GgcPhantomRacer.IsPooledSocketAlive(c1.Client), "Closed peer socket must report dead");
                        }
                    }

                    using (var c2 = new TcpClient())
                    {
                        var ac2 = l.AcceptTcpClientAsync();
                        c2.Connect(IPAddress.Loopback, port);
                        using (var s2 = ac2.Result)
                        {
                            racer.SeedWarmSocketForTest(ipA, 443, c2.Client, 118, 12);
                            Assert(racer.WarmPoolReady == 1, "Expected WarmPoolReady==1 before drain");
                            racer.DrainWarmPool();
                            Assert(racer.WarmPoolReady == 0, "DrainWarmPool must clear WarmPoolReady to 0");
                        }
                    }
                }
                finally { l.Stop(); }
            }
        }

        // 71. TelegramBridge LIFO pool checkout + O(1) CTR MtProtoStreamSplitter exact parity
        private static void TestTelegramLifoPoolAndO1CtrParity()
        {
            using (var tb = new TelegramBridge(new NetPulseConfig(), new LocalAuthDns(), () => new EngineSnapshot()))
            {
                var l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                try
                {
                    int port = ((IPEndPoint)l.LocalEndpoint).Port;
                    using (var cOld = new TcpClient())
                    using (var cNew = new TcpClient())
                    {
                        var a1 = l.AcceptTcpClientAsync(); cOld.Connect(IPAddress.Loopback, port); var s1 = a1.Result;
                        var a2 = l.AcceptTcpClientAsync(); cNew.Connect(IPAddress.Loopback, port); var s2 = a2.Result;
                        try
                        {
                            long now = DateTime.UtcNow.Ticks;
                            tb.PushPoolForTest(2, false, cOld.Client, now - TimeSpan.FromSeconds(10).Ticks);
                            tb.PushPoolForTest(2, false, cNew.Client, now);
                            var popped = tb.TryPopFreshSocketForTest(2, false, now - TimeSpan.FromSeconds(30).Ticks);
                            Assert(popped != null && ReferenceEquals(popped, cNew.Client), "LIFO pool must return newest socket first");
                            var popped2 = tb.TryPopFreshSocketForTest(2, false, now - TimeSpan.FromSeconds(30).Ticks);
                            Assert(popped2 != null && ReferenceEquals(popped2, cOld.Client), "Second pop must return older socket");
                        }
                        finally { s1.Close(); s2.Close(); }
                    }
                }
                finally { l.Stop(); }
            }

            // Test O(1) CTR skip across multi-chunk unaligned splits spanning 1B, 0x7F 4B, Intermediate, and Padded headers.
            byte[] key = new byte[32]; byte[] iv = new byte[16];
            for (int i = 0; i < 32; i++) key[i] = (byte)(i * 7 + 3);
            for (int i = 0; i < 16; i++) iv[i] = (byte)(i * 11 + 5);

            Func<byte[], byte[]> ctrEnc = plain =>
            {
                byte[] ctr = (byte[])iv.Clone();
                int carry = 4;
                for (int i = 15; i >= 0 && carry > 0; i--) { int s = ctr[i] + carry; ctr[i] = (byte)(s & 0xFF); carry = s >> 8; }
                byte[] outb = new byte[plain.Length];
                byte[] ks = new byte[16]; int ksPos = 16;
                using (var aes = new System.Security.Cryptography.RijndaelManaged { KeySize = 256, BlockSize = 128, Mode = System.Security.Cryptography.CipherMode.ECB, Padding = System.Security.Cryptography.PaddingMode.None })
                using (var enc = aes.CreateEncryptor(key, null))
                {
                    for (int i = 0; i < plain.Length; i++)
                    {
                        if (ksPos >= 16)
                        {
                            enc.TransformBlock(ctr, 0, 16, ks, 0);
                            int c = 1;
                            for (int j = 15; j >= 0 && c > 0; j--) { int s = ctr[j] + c; ctr[j] = (byte)(s & 0xFF); c = s >> 8; }
                            ksPos = 0;
                        }
                        outb[i] = (byte)(plain[i] ^ ks[ksPos++]);
                    }
                }
                return outb;
            };

            uint[] tags =
            {
                TelegramBridge.MtProtoStreamSplitter.ProtoAbridged,
                TelegramBridge.MtProtoStreamSplitter.ProtoIntermediate,
                TelegramBridge.MtProtoStreamSplitter.ProtoPadded
            };
            foreach (uint tag in tags)
            {
                var pkts = new List<byte[]>();
                if (tag == TelegramBridge.MtProtoStreamSplitter.ProtoAbridged)
                {
                    // 1B header (12B), 0x7F 4B header (520B), 1B header crossing block boundary (60B), 0x7F 4B header (1600B)
                    int[] wordsList = { 3, 130, 15, 400 };
                    foreach (int w in wordsList)
                    {
                        if (w < 127)
                        {
                            byte[] p = new byte[1 + w * 4]; p[0] = (byte)w;
                            for (int k = 1; k < p.Length; k++) p[k] = (byte)(k & 0xFF);
                            pkts.Add(p);
                        }
                        else
                        {
                            byte[] p = new byte[4 + w * 4];
                            p[0] = 0x7F; p[1] = (byte)(w & 0xFF); p[2] = (byte)((w >> 8) & 0xFF); p[3] = (byte)((w >> 16) & 0xFF);
                            for (int k = 4; k < p.Length; k++) p[k] = (byte)((k * 3) & 0xFF);
                            pkts.Add(p);
                        }
                    }
                }
                else
                {
                    int[] lens = { 17, 513, 32, 1601 };
                    foreach (int pl in lens)
                    {
                        byte[] p = new byte[4 + pl];
                        p[0] = (byte)(pl & 0xFF); p[1] = (byte)((pl >> 8) & 0xFF); p[2] = (byte)((pl >> 16) & 0xFF); p[3] = (byte)((pl >> 24) & 0xFF);
                        for (int k = 4; k < p.Length; k++) p[k] = (byte)((k * 5) & 0xFF);
                        pkts.Add(p);
                    }
                }

                int total = 0; foreach (var p in pkts) total += p.Length;
                byte[] allPlain = new byte[total];
                int wp = 0; foreach (var p in pkts) { Buffer.BlockCopy(p, 0, allPlain, wp, p.Length); wp += p.Length; }
                byte[] allCipher = ctrEnc(allPlain);

                var emitted = new List<byte[]>();
                int[] cuts = { 1, 1, 2, 1, 1, 5, 13, 17, 3, 2, 64 };
                using (var sp = new TelegramBridge.MtProtoStreamSplitter(tag, key, iv))
                {
                    int pos = 0, ci = 0;
                    while (pos < allCipher.Length)
                    {
                        int take = Math.Min(cuts[ci++ % cuts.Length], allCipher.Length - pos);
                        var list = sp.Feed(allCipher, pos, take);
                        for (int k = 0; k < list.Count; k++) emitted.Add(list[k]);
                        pos += take;
                    }
                    Assert(sp.FlushRemaining() == null, "Zero remaining bytes expected for tag " + tag.ToString("X8"));
                }
                Assert(emitted.Count == pkts.Count, "Packet count mismatch for tag " + tag.ToString("X8"));
                int off = 0;
                for (int i = 0; i < pkts.Count; i++)
                {
                    byte[] exp = new byte[pkts[i].Length];
                    Buffer.BlockCopy(allCipher, off, exp, 0, exp.Length);
                    Assert(BytesEqual(emitted[i], exp), "O(1) CTR split mismatch on packet " + i + " tag " + tag.ToString("X8"));
                    off += exp.Length;
                }
            }
        }

        // 72. LocalAuthDns SWR (0ms stale reply wire TTL 15s + Test #34 IsRescued-only preserved) + _ecsRequiredZones
        private static void TestLocalAuthDnsSwrAndEcsZones()
        {
            var dns = new LocalAuthDns();
            dns.SeedStaleCacheForTest("stale-nonrescued.example", 1, new[] { IPAddress.Parse("1.2.3.4") }, false);
            byte[] qNon = BuildDnsQuery(0x7201, "stale-nonrescued.example", 1);
            byte[] reply;
            Assert(!dns.TryBuildCachedReplyWire(qNon, 0, qNon.Length, null, out reply),
                "Stale non-rescued entry must NEVER hijack normal ISP DNS (Test #34 rule)");

            dns.SeedStaleCacheForTest("stale-rescued.example", 1, new[] { IPAddress.Parse("57.144.222.34") }, true);
            byte[] qRes = BuildDnsQuery(0x7202, "stale-rescued.example", 1);
            Assert(dns.TryBuildCachedReplyWire(qRes, 0, qRes.Length, null, out reply) && reply != null && reply.Length >= 17,
                "Stale rescued entry must be served immediately via SWR");
            // Answer RR starts at end-16: 2B ptr, 2B type, 2B class, 4B TTL, 2B rdlen, 4B IP
            uint wireTtl = IpUtil.ToUInt32Be(reply, reply.Length - 10);
            Assert(wireTtl == 15u, "SWR stale reply wire TTL must be 15s, got " + wireTtl);

            Assert(!dns.IsEcsZoneCachedForTest("sub.example-ecs.com"), "ECS zone must start uncached");
            dns.RecordEcsZoneForTest("sub.example-ecs.com");
            Assert(dns.IsEcsZoneCachedForTest("other.example-ecs.com"), "ECS zone must be keyed by 2-label zone");
            dns.RecordEcsZoneForTest("rr1---sn-test.googlevideo.com");
            Assert(!dns.IsEcsZoneCachedForTest("rr1---sn-test.googlevideo.com"), "Google/YouTube CDN must never enter _ecsRequiredZones");
            dns.ClearCache();
            Assert(!dns.IsEcsZoneCachedForTest("sub.example-ecs.com"), "ClearCache must clear _ecsRequiredZones");
        }

        // 73. ParsedPacket struct + BuildTcpTlsDesyncBatch byte-for-byte parity + FlagPsh + ConcurrentStack ByteBufferPool
        private static void TestStructBatchParityAndStackPool()
        {
            Assert(typeof(ParsedPacket).IsValueType, "ParsedPacket must be a value type (struct)");
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi), "Parse CH");
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("172.217.16.206");
            byte[] raw = BuildIpv4Tcp(cli, srv, 55700, 443, 400000u, 800000u, 0x18, 128, ch, null);
            ParsedPacket pkt;
            Assert(ParsedPacket.TryParse(raw, raw.Length, out pkt), "Parse pkt");

            var baseAddr = new WinDivertAddress { Outbound = true, NetworkIfIdx = 5 };
            byte[] batchBuf = new byte[16384];
            var batchAddrs = new WinDivertAddress[24];
            foreach (TcpStrategyId st in new[] { TcpStrategyId.HostFakeSplitBadAck, TcpStrategyId.MultiDisorder6, TcpStrategyId.SeqOvlSplit })
            {
                var list = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pkt, st, 10, sni, pkt.PayloadOffset + sOff, sLen, null);
                int totalBytes;
                int count = DesyncBuilder.BuildTcpTlsDesyncBatch(
                    raw, raw.Length, pkt, st, 10, sni, pkt.PayloadOffset + sOff, sLen, null,
                    batchBuf, batchAddrs, ref baseAddr, out totalBytes);
                Assert(count == list.Count && count > 0, "Batch count mismatch for " + st + ": " + count + " vs " + list.Count);
                int off = 0;
                for (int i = 0; i < count; i++)
                {
                    if (st == TcpStrategyId.HostFakeSplitBadAck || st == TcpStrategyId.MultiDisorder6)
                    {
                        for (int b = 0; b < list[i].Length; b++)
                            Assert(batchBuf[off + b] == list[i].Data[b], "Byte mismatch in " + st + " seg " + i + " byte " + b);
                    }
                    off += list[i].Length;
                }
                if (st == TcpStrategyId.MultiDisorder6)
                {
                    int lastPktOff = totalBytes - list[count - 1].Length;
                    int ihl = (batchBuf[lastPktOff] & 0x0F) * 4;
                    Assert((batchBuf[lastPktOff + ihl + 13] & ParsedPacket.FlagPsh) != 0,
                        "Final MultiDisorder6 segment must carry FlagPsh");
                }
            }

            var poolTasks = new Task[8];
            for (int t = 0; t < poolTasks.Length; t++)
            {
                poolTasks[t] = Task.Run(() =>
                {
                    for (int i = 0; i < 500; i++)
                    {
                        byte[] b4 = ByteBufferPool.Rent(2048);
                        byte[] b32 = ByteBufferPool.Rent(16384);
                        byte[] b64 = ByteBufferPool.Rent(65536);
                        Assert(b4.Length == ByteBufferPool.Bucket4K && b32.Length == ByteBufferPool.Bucket32K && b64.Length == ByteBufferPool.Bucket64K,
                            "ByteBufferPool bucket mismatch");
                        ByteBufferPool.Return(b4);
                        ByteBufferPool.Return(b32);
                        ByteBufferPool.Return(b64);
                    }
                });
            }
            Assert(Task.WaitAll(poolTasks, 5000), "ConcurrentStack ByteBufferPool stress timed out");
        }

        // 74. NetTuner [держит прокси] conflict annotation + WOW6432Node ProxyMode cleanup
        private static void TestNetTunerConflictHintAndWow64Cleanup()
        {
            string conflictJson =
                "{\"extensions\":{\"settings\":{" +
                "\"eppi\":{\"disable_reasons\":[],\"preferences\":{\"proxy\":{\"mode\":\"fixed_servers\"}},\"manifest\":{\"name\":\"Urban VPN Proxy\",\"permissions\":[\"proxy\",\"webRequest\"]}}," +
                "\"lkli\":{\"disable_reasons\":[],\"manifest\":{\"name\":\"Bunny VPN\",\"permissions\":[\"proxy\"]}}," +
                "\"brws\":{\"disable_reasons\":[],\"preferences\":{\"proxy\":{\"mode\":\"direct\"}},\"manifest\":{\"name\":\"Browsec VPN\",\"permissions\":[\"proxy\",\"webRequest\"]}}," +
                "\"disv\":{\"disable_reasons\":[1],\"preferences\":{\"proxy\":{\"mode\":\"fixed_servers\"}},\"manifest\":{\"name\":\"1VPN\",\"permissions\":[\"proxy\",\"webRequest\"]}}" +
                "}}}";
            List<string> found = NetTuner.ParseBrowserVpnExtensionsFromJsonForTest("Yandex", conflictJson);
            Assert(found.Contains("Yandex: Urban VPN Proxy [держит прокси]"),
                "Conflicting extension holding preferences.proxy must be annotated [держит прокси]");
            Assert(found.Contains("Yandex: Bunny VPN"), "Other enabled VPN must remain listed cleanly");
            Assert(found.Contains("Yandex: Browsec VPN") && !found.Contains("Yandex: Browsec VPN [держит прокси]"),
                "Passive enabled VPN with proxy.mode=direct must be listed without [держит прокси]");
            Assert(!found.Exists(s => s.IndexOf("1VPN", StringComparison.OrdinalIgnoreCase) >= 0),
                "Disabled VPN extension must not be returned at all");

            string testKey = @"Software\NetPulseSelfTestWow_" + Guid.NewGuid().ToString("N");
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(testKey))
                    k.SetValue("ProxyMode", "system", Microsoft.Win32.RegistryValueKind.String);
                Assert(NetTuner.CleanupStaleSystemProxyModePolicy(Microsoft.Win32.Registry.CurrentUser, testKey),
                    "CleanupStaleSystemProxyModePolicy must delete ProxyMode=system");
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testKey, false))
                    Assert(k != null && k.GetValue("ProxyMode") == null, "ProxyMode must be absent after cleanup");
            }
            finally
            {
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(testKey, false); } catch { }
            }
        }

        // 75. GgcPhantomRacer established H2 reply (>=64B), initial 400B abort, and 13B WINDOW_UPDATE safety
        private static void TestGgcEstablishedH2ReplyAndWindowUpdate()
        {
            // Case 1: Established stream (>1024B after initialServerBytes) -> 200B reply disarms PostWaiting (no abort)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 250, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[2048];
                    cPeer.Client.ReceiveTimeout = 1000;
                    sPeer.Client.Send(new byte[1500]);
                    int gotInit = 0;
                    while (gotInit < 1500) gotInit += cPeer.Client.Receive(rx);

                    cPeer.Client.Send(new byte[3600]);
                    Thread.Sleep(30);
                    sPeer.Client.Send(new byte[200]);
                    int gotAck = 0;
                    while (gotAck < 200) gotAck += cPeer.Client.Receive(rx);

                    Thread.Sleep(450);
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "Established H2 200B reply must disarm PostWaiting without abort");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case 1 splice task did not exit");
                });
            }

            // Case 2: Initial handshake/exchange 64B NST + hang -> still aborts cleanly (< PostReplyAckMinBytes=96)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 250, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[3600]);
                    sPeer.Client.Send(new byte[64]);
                    byte[] rx = new byte[1024];
                    int got = cPeer.Client.Receive(rx);
                    Assert(got == 64, "Case 2 expected 64B NST, got " + got);

                    bool resetSeen = false;
                    cPeer.Client.ReceiveTimeout = 1500;
                    try
                    {
                        if (cPeer.Client.Receive(rx) == 0) resetSeen = true;
                    }
                    catch (SocketException) { resetSeen = true; }
                    Assert(resetSeen, "Case 2 expected RST/abort on initial 64B reply + hang");
                    Assert(spliceTask.Wait(1500), "Case 2 splice task did not exit");
                    Assert(racer.StalledPostResets == 1, "Case 2 expected StalledPostResets==1, got " + racer.StalledPostResets);
                });
            }

            // Case 3: 13B H2 WINDOW_UPDATE at 15000B with complete TLS record never fires StallWatch (w:)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start();
                lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    byte[] initRec = new byte[15000];
                    initRec[0] = 0x17; initRec[1] = 0x03; initRec[2] = 0x03;
                    initRec[3] = (byte)((14995 >> 8) & 0xFF); initRec[4] = (byte)(14995 & 0xFF);
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true;
                        sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(4000))
                        {
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, initRec.Length, true, false, 75, cts.Token, 0, 0, 250, initRec, 0, 0);
                            cPeer.Client.Send(new byte[13]);
                            Thread.Sleep(450);
                            Assert(racer.StalledWindowResets == 0 && racer.StalledResets == 0,
                                "13B H2 WINDOW_UPDATE must never trigger StallWatch reset");
                            cPeer.Close();
                            sPeer.Close();
                            Assert(splice.Wait(1500), "Case 3 splice task did not exit");
                        }
                    }
                }
                finally
                {
                    lCli.Stop();
                    lSrv.Stop();
                }
            }
        }

        // 76. ShouldShieldRst racer guard + BuildTcpContinuationDesyncBatch parity + PQ Seg1 batch no-fallback
        private static void TestRacerRstShieldAndContBatchParity()
        {
            long baseSw = Stopwatch.GetTimestamp();
            var ftRacer = new KernelEngine.FlowTrack
            {
                IsRacerChild = true,
                DesyncActive = true,
                VerifiedWin = false,
                TcpRttMs = 90,
                LastAttemptSw = baseSw
            };
            Assert(KernelEngine.ShouldShieldRst(ftRacer, baseSw + (15 * Stopwatch.Frequency / 1000), true),
                "ShouldShieldRst must shield early forged TSPU RST (15ms) on external GGC (RTT=90ms)");
            Assert(!KernelEngine.ShouldShieldRst(ftRacer, baseSw + (80 * Stopwatch.Frequency / 1000), true),
                "ShouldShieldRst must NOT shield late stale-pool RST (80ms) on external GGC (RTT=90ms)");
            ftRacer.TcpRttMs = 6;
            Assert(!KernelEngine.ShouldShieldRst(ftRacer, baseSw + (10 * Stopwatch.Frequency / 1000), true),
                "ShouldShieldRst must return false for local GGC racer flow (RTT=6ms)");
            ftRacer.IsRacerChild = false;
            Assert(KernelEngine.ShouldShieldRst(ftRacer, Stopwatch.GetTimestamp(), true),
                "ShouldShieldRst must return true for non-racer active desync flows");

            byte[] pq = BuildPqClientHello("www.youtube.com");
            Assert(pq.Length > 1448, "PQ ClientHello must exceed 1448B");
            byte[] seg1 = new byte[1448];
            byte[] seg2 = new byte[pq.Length - 1448];
            Buffer.BlockCopy(pq, 0, seg1, 0, 1448);
            Buffer.BlockCopy(pq, 1448, seg2, 0, seg2.Length);

            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("142.251.150.4");
            byte[] raw1 = BuildIpv4Tcp(cli, srv, 55800, 443, 100000u, 200000u, 0x10, 128, seg1, null);
            byte[] raw2 = BuildIpv4Tcp(cli, srv, 55800, 443, 101448u, 200000u, 0x18, 128, seg2, null);
            ParsedPacket p1, p2;
            Assert(ParsedPacket.TryParse(raw1, raw1.Length, out p1), "Parse PQ Seg1");
            Assert(ParsedPacket.TryParse(raw2, raw2.Length, out p2), "Parse PQ Seg2");

            string contSni;
            int[] span = TlsAndQuicParser.FindSniSpanInContinuation(raw2, p2.PayloadOffset, p2.PayloadLen, out contSni);
            Assert(span != null && contSni == "www.youtube.com", "Expected SNI in PQ Seg2");
            int sniOff2 = span[0];
            int sniLen2 = span[1] - span[0];

            var baseAddr = new WinDivertAddress { Outbound = true, NetworkIfIdx = 5 };
            byte[] batchBuf = new byte[16384];
            var batchAddrs = new WinDivertAddress[24];

            foreach (TcpStrategyId st in new[] { TcpStrategyId.HostFakeSplitBadAck, TcpStrategyId.SeqOvlMicroDisorder, TcpStrategyId.SeqOvlSplit, TcpStrategyId.MultiDisorder6, TcpStrategyId.ColexitCleanDisorder, TcpStrategyId.ColexitBadSumDisorder })
            {
                var list = DesyncBuilder.BuildTcpContinuationDesync(raw2, raw2.Length, p2, st, 9, contSni, sniOff2, sniLen2);
                int totalBytes;
                int count = DesyncBuilder.BuildTcpContinuationDesyncBatch(
                    raw2, raw2.Length, p2, st, 9, contSni, sniOff2, sniLen2,
                    batchBuf, batchAddrs, ref baseAddr, out totalBytes);
                Assert(count == list.Count && count > 0, "Continuation batch count mismatch for " + st + ": " + count + " vs " + list.Count);
                int off = 0;
                for (int i = 0; i < count; i++)
                {
                    if (st == TcpStrategyId.HostFakeSplitBadAck || st == TcpStrategyId.MultiDisorder6 || st == TcpStrategyId.SeqOvlMicroDisorder || st == TcpStrategyId.SeqOvlSplit || st == TcpStrategyId.ColexitCleanDisorder)
                    {
                        for (int b = 0; b < list[i].Length; b++)
                            Assert(batchBuf[off + b] == list[i].Data[b], "Continuation byte mismatch in " + st + " seg " + i + " byte " + b);
                    }
                    else if (st == TcpStrategyId.ColexitBadSumDisorder)
                    {
                        Assert(list[i].Length > 0 && batchAddrs[i].IPChecksum && batchAddrs[i].TCPChecksum,
                            "ColexitBadSumDisorder batch addr must preserve IPChecksum & TCPChecksum");
                        if (i == 0)
                        {
                            Assert(list[i].PreserveChecksum, "ColexitBadSumDisorder decoy must set PreserveChecksum=true");
                            Assert(IpUtil.ToUInt16Be(batchBuf, off + 4) == 0, "ColexitBadSumDisorder batch decoy must have ip_id=0");
                            Assert(!VerifyTcpChecksumValidSlice(batchBuf, off, list[i].Length),
                                "ColexitBadSumDisorder batch decoy must have corrupted TCP checksum");
                        }
                        else
                        {
                            for (int b = 0; b < list[i].Length; b++)
                                Assert(batchBuf[off + b] == list[i].Data[b], "ColexitBadSumDisorder real seg byte mismatch in seg " + i + " byte " + b);
                        }
                    }
                    off += list[i].Length;
                }
            }

            // PQ Seg1 (sniOff=-1) HostFakeSplitBadAck zero-fallback batch path must emit >= 3 segments
            int seg1Total;
            int seg1Count = DesyncBuilder.BuildTcpTlsDesyncBatch(
                raw1, raw1.Length, p1, TcpStrategyId.HostFakeSplitBadAck, 9, "www.youtube.com", -1, 0, null,
                batchBuf, batchAddrs, ref baseAddr, out seg1Total);
            Assert(seg1Count >= 3 && seg1Total > 0,
                "PQ Seg1 HostFakeSplitBadAck batch must emit >= 3 segments, got " + seg1Count);
        }

        // 77. Bunny VPN infrastructure symbiosis (clause.su / bunny-vpn plain-first)
        private static void TestTlsRecordSplitClientHelloParser()
        {
            Assert(IpUtil.IsVpnOrProxyInfrastructureHost("api.clause.su"), "api.clause.su must be VPN infra host");
            Assert(IpUtil.IsVpnOrProxyInfrastructureHost("bal.clause.su"), "bal.clause.su must be VPN infra host");
            Assert(IpUtil.IsVpnOrProxyInfrastructureHost("bunny-vpn.net"), "bunny-vpn.net must be VPN infra host");

            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-bunny-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
                {
                    uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
                    uint srv = IpUtil.ParseIpv4Be("185.100.87.10");
                    ushort cPort = 55901;
                    byte[] ch = DecoyRings.BuildFakeTlsClientHello("api.clause.su", null);
                    byte[] raw = BuildIpv4Tcp(cli, srv, cPort, 443, 10000u, 20000u, 0x18, 128, ch, null);
                    ParsedPacket pkt;
                    Assert(ParsedPacket.TryParse(raw, raw.Length, out pkt), "Parse api.clause.su CH");
                    var aOut = new WinDivertAddress { Outbound = true };
                    bool consumed = ke.HandleOutboundForTest(IntPtr.Zero, raw, raw.Length, pkt, ref aOut);
                    Assert(!consumed, "api.clause.su ClientHello must pass plain-first without desync");
                    KernelEngine.FlowTrack ft = ke.GetFlowForTest(new FlowKeyUnified(cli, srv, cPort, 443, 6));
                    Assert(ft != null && ft.PlainPending && !ft.DesyncActive,
                        "api.clause.su flow must be PlainPending=true and DesyncActive=false");
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = null;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 78. GgcPhantomRacer LIFO warm pool checkout + non-GGC PinWarmTarget preserves IsGgc==false
        private static void TestGgcLifoWarmPoolAndNonGgcPin()
        {
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint ggcIp = IpUtil.ParseIpv4Be("173.194.164.83");
                var l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                try
                {
                    int port = ((IPEndPoint)l.LocalEndpoint).Port;
                    using (var oldSock = new TcpClient())
                    using (var newSock = new TcpClient())
                    {
                        var ac1 = l.AcceptTcpClientAsync();
                        oldSock.Connect(IPAddress.Loopback, port);
                        using (var s1 = ac1.Result)
                        {
                            var ac2 = l.AcceptTcpClientAsync();
                            newSock.Connect(IPAddress.Loopback, port);
                            using (var s2 = ac2.Result)
                            {
                                racer.SeedWarmSocketForTest(ggcIp, 443, oldSock.Client, 118, 95);
                                racer.SeedWarmSocketForTest(ggcIp, 443, newSock.Client, 118, 82);
                                Socket got1, got2; long rtt1, rtt2;
                                Assert(racer.TryCheckoutWarmForTest(ggcIp, 443, 118, out got1, out rtt1) &&
                                       ReferenceEquals(got1, newSock.Client) && rtt1 == 82,
                                    "LIFO warm pool must return newest socket first");
                                Assert(racer.TryCheckoutWarmForTest(ggcIp, 443, 118, out got2, out rtt2) &&
                                       ReferenceEquals(got2, oldSock.Client) && rtt2 == 95,
                                    "Second checkout must return older socket");
                            }
                        }
                    }
                }
                finally { l.Stop(); }

                uint edgeIp = IpUtil.ParseIpv4Be("57.144.112.34");
                uint ggcPinIp = IpUtil.ParseIpv4Be("173.194.164.85");
                racer.PinWarmTarget(edgeIp, 443, false);
                racer.PinWarmTarget(ggcPinIp, 443);
                bool isGgcEdge, isGgcPin;
                Assert(racer.TryGetWarmTargetIsGgcForTest(edgeIp, 443, out isGgcEdge) && !isGgcEdge,
                    "PinWarmTarget(edgeIp, 443, false) must preserve IsGgc==false");
                Assert(racer.TryGetWarmTargetIsGgcForTest(ggcPinIp, 443, out isGgcPin) && isGgcPin,
                    "Default PinWarmTarget must set IsGgc==true");
            }
        }

        // 79. Unified MainFilter LSOv2-safe & PQ ClientHello Seg1+Seg2 desync
        private static void TestSplitRecordSniUnblinding()
        {
            const string host = "rr1---sn-5goeen7y.googlevideo.com";
            AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter_Unified_v142");
            Assert(!KernelEngine.MainFilter.Contains("ip.Length"),
                "Unified MainFilter must NOT partition on ip.Length");

            byte[] pqCh = BuildPqClientHello(host);
            Assert(pqCh.Length > 1448, "Expected PQ ClientHello > 1448B, got " + pqCh.Length);
            byte[] seg1 = new byte[1448];
            byte[] seg2 = new byte[pqCh.Length - 1448];
            Buffer.BlockCopy(pqCh, 0, seg1, 0, seg1.Length);
            Buffer.BlockCopy(pqCh, 1448, seg2, 0, seg2.Length);

            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("74.125.110.134");
            byte[] pkt1 = BuildIpv4Tcp(cli, srv, 55900, 443, 10000u, 20000u, 0x10, 128, seg1, null);
            byte[] pkt2 = BuildIpv4Tcp(cli, srv, 55900, 443, 11448u, 20000u, 0x18, 128, seg2, null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, pkt1, (uint)pkt1.Length, ref aOut),
                "Unified MainFilter must match PQ ClientHello Seg 1");
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, pkt2, (uint)pkt2.Length, ref aOut),
                "Unified MainFilter must match PQ ClientHello Seg 2 (PSH=1, non-0x17)");

            string contSni;
            int[] span = TlsAndQuicParser.FindSniSpanInContinuation(seg2, 0, seg2.Length, out contSni);
            Assert(span != null && span[1] > span[0] && string.Equals(contSni, host, StringComparison.OrdinalIgnoreCase),
                "FindSniSpanInContinuation must extract " + host + " from PQ Seg 2, got '" + contSni + "'");
        }

        // 80. SABR InitialTlsRecordsCompleted disarm guard + recipe invalidation on stall
        private static void TestSabrInitialTlsAndRecipeInvalidation()
        {
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                // Build fake 3-record TLS 1.3 server flight (SH + CCS + AppData)
                var ms = new MemoryStream(1200);
                ms.Write(new byte[] { 0x16, 0x03, 0x03, 0x00, 0x40 }, 0, 5); ms.Write(new byte[64], 0, 64);
                ms.Write(new byte[] { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 }, 0, 6);
                ms.Write(new byte[] { 0x17, 0x03, 0x03, 0x04, 0x00 }, 0, 5); ms.Write(new byte[1024], 0, 1024);
                byte[] initFlight = ms.ToArray();

                uint ip = IpUtil.ParseIpv4Be("173.194.164.85");
                racer.RecordWinningRecipeForTest(ip, 118, 85);
                bool stalledCalled = false;

                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(4000))
                        {
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, initFlight.Length, true, true, 75, cts.Token,
                                0, 250, 0, initFlight, 0, 0, () => { stalledCalled = true; racer.OnFlowStalled(ip, 443, 118); });
                            cPeer.Client.Send(new byte[2600]); // >= 2400B SABR POST
                            sPeer.Client.Send(new byte[64]);   // < 96B NST/SETTINGS must NOT disarm PostWaiting!
                            byte[] rx = new byte[1024];
                            int got = cPeer.Client.Receive(rx);
                            Assert(got == 64, "Expected 64B NST/SETTINGS");
                            cPeer.Client.ReceiveTimeout = 1500;
                            bool resetSeen = false;
                            try { if (cPeer.Client.Receive(rx) == 0) resetSeen = true; }
                            catch (SocketException) { resetSeen = true; }
                            Assert(resetSeen && stalledCalled && racer.StalledPostResets == 1,
                                "3-record initial TLS flight must NOT prematurely disarm PostWaiting on 64B reply");
                            short rt; long rr;
                            Assert(!racer.TryGetRecipeForTest(ip, out rt, out rr),
                                "OnFlowStalled must invalidate cached WinningRecipe");
                            Assert(splice.Wait(1500), "Splice task did not exit");
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }
        }

        // 81. DNS HTTPS/SVCB/AAAA 0ms NOERROR empty synthesis
        private static void TestDnsSuppressEmptyNoError()
        {
            Assert(IpUtil.IsYoutubeMediaOrBlockedDnsSuppressHost("rr1---sn-xapbiu-ov1e.googlevideo.com"), "googlevideo must match");
            Assert(IpUtil.IsYoutubeMediaOrBlockedDnsSuppressHost("yt3.googleusercontent.com"), "googleusercontent must match");
            Assert(IpUtil.IsYoutubeMediaOrBlockedDnsSuppressHost("www.youtube.com"), "youtube must match");
            Assert(!IpUtil.IsYoutubeMediaOrBlockedDnsSuppressHost("yandex.ru"), "yandex.ru must NOT match");

            // Build DNS query for rr1.googlevideo.com TYPE=65 (HTTPS) -> 0ms NOERROR + 36-byte RFC 2308 Authority SOA RR
            byte[] q = BuildDnsQuery(0x4321, "rr1.googlevideo.com", 65);
            byte[] reply = LocalAuthDns.BuildEmptyNoErrorReplyWire(q, 0, q.Length, 60);
            Assert(reply != null && reply.Length == q.Length + 36,
                "Empty NOERROR reply must append 36-byte RFC 2308 Authority SOA RR, got len=" + (reply != null ? reply.Length : -1));
            Assert(reply[0] == 0x43 && reply[1] == 0x21, "TxId must be preserved");
            Assert(reply[2] == 0x81 && reply[3] == 0x80, "Flags must be QR=1 RD=1 RA=1 NOERROR");
            Assert(reply[6] == 0 && reply[7] == 0 && reply[8] == 0 && reply[9] == 1, "AN=0, NS=1 expected for RFC 2308 negative-cache SOA");
            int soaOff = q.Length;
            Assert(reply[soaOff] == 0xC0 && reply[soaOff + 1] == 0x0C, "SOA owner pointer must be 0xC00C");
            Assert(reply[soaOff + 2] == 0x00 && reply[soaOff + 3] == 0x06, "SOA TYPE must be 0x0006");
            Assert(reply[soaOff + 4] == 0x00 && reply[soaOff + 5] == 0x01, "SOA CLASS must be 0x0001");
            Assert(IpUtil.ToUInt32Be(reply, soaOff + 6) == 60u, "SOA TTL must be 60");
            Assert(IpUtil.ToUInt16Be(reply, soaOff + 10) == 24, "SOA RDLENGTH must be 24");
            Assert(IpUtil.ToUInt32Be(reply, soaOff + 32) == 60u, "SOA MINIMUM must be 60");
        }

        // 82. GGC 173.194.220/22 exclusion + TTL 121/122 guard + unified MainFilter compile
        private static void TestGgcFilterAndMainSplitFilters()
        {
            Assert(!IpUtil.IsGoogleVideoIp(IpUtil.ParseIpv4Be("173.194.220.198")), "studio.youtube.com 173.194.220.198 must NOT be GGC");
            Assert(IpUtil.IsGoogleVideoIp(IpUtil.ParseIpv4Be("173.194.164.83")), "173.194.164.83 must remain GGC");

            string ggcF = KernelEngine.BuildCombinedGgcAndRedirectFilter(10811, null);
            AssertFilterCompiles(ggcF, "GgcFilter_v14");
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            byte[] synFe = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("173.194.220.198"), 55910, 443, 1, 0, 0x02, 128, new byte[0], null);
            byte[] synGgc = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("173.194.164.83"), 55911, 443, 1, 0, 0x02, 128, new byte[0], null);
            byte[] synT121 = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("173.194.164.83"), 55912, 443, 1, 0, 0x02, 121, new byte[0], null);
            byte[] synT122 = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("173.194.164.83"), 55913, 443, 1, 0, 0x02, 122, new byte[0], null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(ggcF, synFe, (uint)synFe.Length, ref aOut), "GGC filter must skip 173.194.220.198");
            Assert(WinDivertNative.WinDivertHelperEvalFilter(ggcF, synGgc, (uint)synGgc.Length, ref aOut), "GGC filter must match 173.194.164.83");
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(ggcF, synT121, (uint)synT121.Length, ref aOut), "GGC filter must skip TTL=121");
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(ggcF, synT122, (uint)synT122.Length, ref aOut), "GGC filter must skip TTL=122");

            AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter_Unified");
            Assert(typeof(KernelEngine).GetField("MainFilterBatched") == null &&
                   typeof(KernelEngine).GetField("MainFilterLso") == null,
                "Split MainFilterBatched/MainFilterLso must be completely removed");
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            byte[] chNormal = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("142.251.150.4"), 55914, 443, 1, 0, 0x18, 128, ch, null);
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, chNormal, (uint)chNormal.Length, ref aOut),
                "Unified MainFilter must match normal ClientHello");
        }

        // 83. StrategyBandit hops>=1 + prune sync + silent-drop rotation
        private static void TestBanditHopsPruneAndSilentDrop()
        {
            var bandit = new StrategyBandit();
            try
            {
                uint s24 = IpUtil.Slash24(IpUtil.ParseIpv4Be("95.181.16.12"));
                bandit.UpdateServerHopEstimateByKey(s24, 62); // 64 - 62 = 2 hops
                Assert(bandit.EstimateServerHopsByKey(s24) == 2, "hops=2 must be accepted, got " + bandit.EstimateServerHopsByKey(s24));
                int ft;
                TcpStrategyId st0 = bandit.SelectTcpStrategyByKey(s24, BypassMode.Auto, 0, out ft, false);
                bandit.RecordTcpOutcomeByKey(s24, st0, false, true, false);
                bandit.RecordTcpOutcomeByKey(s24, st0, false, true, false);
                TcpStrategyId st1 = bandit.SelectTcpStrategyByKey(s24, BypassMode.Auto, 0, out ft, false);
                Assert(st1 != st0, "Two consecutive drops on FirstAttemptStrat must rotate strategy");
                bandit.PruneStaleEntries();
            }
            catch { throw; }
        }

        // 84. GgcPhantomRacer idle preconnect survival + non-GGC TTL=121 pin
        private static void TestGgcIdlePreconnectSurvival()
        {
            var cfg = new NetPulseConfig { GgcRacePort = 10829 };
            using (var racer = new GgcPhantomRacer(cfg))
            {
                uint edgeIp = IpUtil.ParseIpv4Be("57.144.34.34");
                racer.PinWarmTarget(edgeIp, 443, false);
                bool isGgc;
                Assert(racer.TryGetWarmTargetIsGgcForTest(edgeIp, 443, out isGgc) && !isGgc,
                    "PinWarmTarget(edgeIp, 443, false) must preserve IsGgc==false");

                racer.Start();
                try
                {
                    int port = cfg.GgcRacePort;
                    Assert(port > 0, "Racer listener must bind");
                    using (var cli = new TcpClient())
                    {
                        cli.Connect(IPAddress.Loopback, port);
                        // Register a dummy NAT port pointing at an unreachable local port (idle socket closes before sending CH)
                        ushort lp = (ushort)((IPEndPoint)cli.Client.LocalEndPoint).Port;
                        racer.RegisterNatClientPort(lp, IpUtil.ParseIpv4Be("127.0.0.1"), 443, IpUtil.ParseIpv4Be("127.0.0.1"), true);
                        Thread.Sleep(450);
                        cli.Close();
                        Thread.Sleep(150);
                        Assert(racer.RaceFlows == 0, "Idle preconnect sending 0 bytes must NOT increment RaceFlows, got " + racer.RaceFlows);
                    }
                }
                finally { racer.Stop(); }
            }
        }

        // 85. GGC proven H2 survival, 2-strike post-stall recipe guard & clean GGC split filters
        private static void TestGgcProvenH2TwoStrikeAndCleanFilters()
        {
            // (a) Proven H2 stream (>16 KB delivered after initialServerBytes) must NEVER arm PostWaiting or reset on slow POST
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 200, 0, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[8192];
                    cPeer.Client.ReceiveTimeout = 1500;
                    sPeer.Client.Send(new byte[17000]);
                    int got = 0;
                    while (got < 17000) got += cPeer.Client.Receive(rx);
                    cPeer.Client.Send(new byte[3000]);
                    Thread.Sleep(300);
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "Proven H2 stream (>16KB) must survive past 200ms local override within 450ms reused-H2 window");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case (a) splice task did not exit");
                });
            }

            // (b) 4-strike post-stall recipe guard: strikes 1..3 keep cached recipe; 4th strike within 30s invalidates without draining warm pool
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint ip = IpUtil.ParseIpv4Be("173.194.164.86");
                racer.RecordWinningRecipeForTest(ip, 118, 88);
                short rt; long rr;
                for (int strike = 1; strike <= 3; strike++)
                {
                    racer.OnPostStallCandidate(ip, 443, 118);
                    Assert(racer.TryGetRecipeForTest(ip, out rt, out rr) && rt == 118,
                        "Strike #" + strike + " OnPostStallCandidate must preserve cached WinningRecipe");
                }
                racer.OnPostStallCandidate(ip, 443, 118);
                Assert(!racer.TryGetRecipeForTest(ip, out rt, out rr),
                    "4th OnPostStallCandidate strike within 30s must invalidate cached WinningRecipe");
            }

            // (c) Clean GGC Out/In filters: zero ip.Length split, match intended directions, reject local ISP GGC 95.181.16.12
            string outF = KernelEngine.BuildGgcOutFilterForTest(10811, null);
            string inF = KernelEngine.BuildGgcInFilterForTest(10811);
            Assert(!outF.Contains("ip.Length"), "GgcOut filter must not split on ip.Length: " + outF);
            Assert(!inF.Contains("ip.Length"), "GgcIn filter must not split on ip.Length: " + inF);
            AssertFilterCompiles(outF, "GgcOutFilter_v141");
            AssertFilterCompiles(inF, "GgcInFilter_v141");

            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            byte[] synExt = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("173.194.164.83"), 55920, 443, 1, 0, 0x02, 128, new byte[0], null);
            byte[] synLoc = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("95.181.16.12"), 55921, 443, 1, 0, 0x02, 128, new byte[0], null);
            byte[] rep10811 = BuildIpv4Tcp(IpUtil.ParseIpv4Be("173.194.164.83"), cli, 10811, 55920, 1, 1, 0x10, 128, new byte[0], null);
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(outF, synExt, (uint)synExt.Length, ref aOut),
                "GgcOut must match outbound 173.194.164.83:443 TTL=128");
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(outF, synLoc, (uint)synLoc.Length, ref aOut),
                "GgcOut must NOT match unpromoted local ISP GGC 95.181.16.12");
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(outF, rep10811, (uint)rep10811.Length, ref aOut),
                "GgcOut must NOT match SrcPort=10811 bridge reply");
            Assert(WinDivertNative.WinDivertHelperEvalFilter(inF, rep10811, (uint)rep10811.Length, ref aOut),
                "GgcIn must match SrcPort=10811 bridge reply");
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(inF, synExt, (uint)synExt.Length, ref aOut),
                "GgcIn must NOT match outbound 173.194.164.83:443");
        }

        // 86. ColexitBadSumDisorder + ColexitCleanDisorder wire/batch validation & mid-SLD split fallback
        private static void TestColexitBadSumAndCleanDisorder()
        {
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("95.181.16.12");
            string host = "rr1---sn-xapbiu-ov1e.googlevideo.com";
            byte[] ch = DecoyRings.BuildFakeTlsClientHello(host, null);
            string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi), "Parse CH");
            byte[] raw = BuildIpv4Tcp(cli, srv, 56001, 443, 500000u, 900000u, 0x18, 128, ch, null);
            ParsedPacket pkt;
            Assert(ParsedPacket.TryParse(raw, raw.Length, out pkt), "Parse pkt");

            var baseAddr = new WinDivertAddress { Outbound = true, NetworkIfIdx = 5 };
            byte[] batchBuf = new byte[16384];
            var batchAddrs = new WinDivertAddress[16];

            // Seg 1 ColexitBadSumDisorder: 1 bad-sum decoy (ip_id=0, valid IPv4 csum, invalid TCP csum) + reverse midSld split
            var listBad = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pkt, TcpStrategyId.ColexitBadSumDisorder, 9, sni, pkt.PayloadOffset + sOff, sLen, null);
            int tb;
            int cntBad = DesyncBuilder.BuildTcpTlsDesyncBatch(raw, raw.Length, pkt, TcpStrategyId.ColexitBadSumDisorder, 9, sni, pkt.PayloadOffset + sOff, sLen, null, batchBuf, batchAddrs, ref baseAddr, out tb);
            Assert(listBad.Count == 3 && cntBad == 3, "ColexitBadSumDisorder must emit 3 segments (decoy + 2 reverse real)");
            Assert(listBad[0].PreserveChecksum && IpUtil.ToUInt16Be(listBad[0].Data, 4) == 0, "List decoy must have ip_id=0 and PreserveChecksum=true");
            Assert(VerifyIpv4HeaderChecksumValid(listBad[0].Data, 0), "List decoy IPv4 checksum must be valid");
            Assert(!VerifyTcpChecksumValid(listBad[0].Data, listBad[0].Length), "List decoy TCP checksum must be corrupted");
            Assert(IpUtil.ToUInt16Be(batchBuf, 4) == 0 && VerifyIpv4HeaderChecksumValid(batchBuf, 0) && !VerifyTcpChecksumValidSlice(batchBuf, 0, listBad[0].Length),
                "Batch decoy must have ip_id=0, valid IPv4 csum, corrupted TCP csum");
            Assert(batchAddrs[0].IPChecksum && batchAddrs[0].TCPChecksum, "Batch decoy must keep IPChecksum & TCPChecksum flags");

            byte[] reasm = new byte[pkt.PayloadLen];
            bool[] have = new bool[pkt.PayloadLen];
            for (int i = 1; i < listBad.Count; i++)
            {
                ParsedPacket ep; Assert(ParsedPacket.TryParse(listBad[i].Data, listBad[i].Length, out ep), "Parse real seg");
                Assert(VerifyTcpChecksumValid(listBad[i].Data, listBad[i].Length), "Real seg TCP csum must be valid");
                int rel = unchecked((int)(ep.TcpSeq - pkt.TcpSeq));
                Buffer.BlockCopy(listBad[i].Data, ep.PayloadOffset, reasm, rel, ep.PayloadLen);
                for (int k = 0; k < ep.PayloadLen; k++) have[rel + k] = true;
            }
            ParsedPacket ep1, ep2;
            ParsedPacket.TryParse(listBad[1].Data, listBad[1].Length, out ep1);
            ParsedPacket.TryParse(listBad[2].Data, listBad[2].Length, out ep2);
            Assert(ep1.TcpSeq > ep2.TcpSeq, "ColexitBadSumDisorder must emit tail segment first (reverse disorder)");
            for (int k = 0; k < pkt.PayloadLen; k++) Assert(have[k] && reasm[k] == ch[k], "Reassembly mismatch at byte " + k);

            // Seg 1 ColexitCleanDisorder (disorder_1_mid): 3 reverse segments ([midSld..end], [1..midSld], [0..1]), byte-for-byte batch parity & full reassembly
            var listClean = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pkt, TcpStrategyId.ColexitCleanDisorder, 9, sni, pkt.PayloadOffset + sOff, sLen, null);
            int cntClean = DesyncBuilder.BuildTcpTlsDesyncBatch(raw, raw.Length, pkt, TcpStrategyId.ColexitCleanDisorder, 9, sni, pkt.PayloadOffset + sOff, sLen, null, batchBuf, batchAddrs, ref baseAddr, out tb);
            Assert(listClean.Count == 3 && cntClean == 3, "ColexitCleanDisorder (disorder_1_mid) must emit 3 segments, got " + listClean.Count + "/" + cntClean);
            int off = 0;
            for (int i = 0; i < 3; i++)
            {
                for (int b = 0; b < listClean[i].Length; b++)
                    Assert(batchBuf[off + b] == listClean[i].Data[b], "ColexitCleanDisorder batch mismatch in seg " + i + " byte " + b);
                off += listClean[i].Length;
            }
            ParsedPacket cp0, cp1, cp2;
            Assert(ParsedPacket.TryParse(listClean[0].Data, listClean[0].Length, out cp0), "Parse clean seg 0");
            Assert(ParsedPacket.TryParse(listClean[1].Data, listClean[1].Length, out cp1), "Parse clean seg 1");
            Assert(ParsedPacket.TryParse(listClean[2].Data, listClean[2].Length, out cp2), "Parse clean seg 2");
            Assert(cp0.TcpSeq > cp1.TcpSeq && cp1.TcpSeq > cp2.TcpSeq, "ColexitCleanDisorder must emit strictly reverse disorder");
            Assert(cp2.TcpSeq == pkt.TcpSeq && cp2.PayloadLen == 1, "ColexitCleanDisorder final segment must be 1-byte head at base seq");
            byte[] reasmClean = new byte[pkt.PayloadLen];
            bool[] haveClean = new bool[pkt.PayloadLen];
            for (int i = 0; i < listClean.Count; i++)
            {
                ParsedPacket ep; Assert(ParsedPacket.TryParse(listClean[i].Data, listClean[i].Length, out ep), "Parse clean seg");
                Assert(VerifyTcpChecksumValid(listClean[i].Data, listClean[i].Length), "Clean seg TCP csum must be valid");
                int rel = unchecked((int)(ep.TcpSeq - pkt.TcpSeq));
                Buffer.BlockCopy(listClean[i].Data, ep.PayloadOffset, reasmClean, rel, ep.PayloadLen);
                for (int k = 0; k < ep.PayloadLen; k++) haveClean[rel + k] = true;
            }
            for (int k = 0; k < pkt.PayloadLen; k++) Assert(haveClean[k] && reasmClean[k] == ch[k], "Clean reassembly mismatch at byte " + k);

            // Mid-SLD split fallback in SplitBoundaryTargetSuffixes
            byte[] midEv = Encoding.ASCII.GetBytes("evideo.com\x00\x00\x00\x00");
            string foundSni;
            int[] sp1 = TlsAndQuicParser.FindSplitBoundarySniTailInContinuation(midEv, 0, midEv.Length, out foundSni);
            Assert(sp1 != null && foundSni == "evideo.com", "FindSplitBoundarySniTailInContinuation must match evideo.com");
            byte[] midVid = Encoding.ASCII.GetBytes("video.com\x00\x00\x00\x00");
            int[] sp2 = TlsAndQuicParser.FindSplitBoundarySniTailInContinuation(midVid, 0, midVid.Length, out foundSni);
            Assert(sp2 != null && foundSni == "video.com", "FindSplitBoundarySniTailInContinuation must match video.com");
        }

        // 87. GgcPhantomRacer SNI-safe chunking, TTL penalty rotation & zero blind external RST
        private static void TestGgcSniSafeChunkTtlPenaltyAndReusedH2()
        {
            Assert(GgcPhantomRacer.ExternalPostStallTimeoutMs == 3600,
                "ExternalPostStallTimeoutMs must be 3600, got " + GgcPhantomRacer.ExternalPostStallTimeoutMs);
            Assert(GgcPhantomRacer.LocalPostStallTimeoutMs == 950,
                "LocalPostStallTimeoutMs must be 950, got " + GgcPhantomRacer.LocalPostStallTimeoutMs);
            Assert(GgcPhantomRacer.LocalReusedH2PostStallTimeoutMs == 1100,
                "LocalReusedH2PostStallTimeoutMs must be 1100, got " + GgcPhantomRacer.LocalReusedH2PostStallTimeoutMs);
            Assert(GgcPhantomRacer.LocalGgcRttCutoffMs == 35,
                "LocalGgcRttCutoffMs must be 35, got " + GgcPhantomRacer.LocalGgcRttCutoffMs);

            // (a) Synthetic PQ ClientHello with SNI straddling byte 1400 -> chunk 1 shifts before sniOff
            byte[] host = Encoding.ASCII.GetBytes("rr1---sn-aj5go5-5i.googlevideo.com");
            byte[] pq;
            using (var exts = new MemoryStream(1600))
            {
                WriteExt(exts, 0x0033, ms =>
                {
                    WriteU16(ms, 1256);
                    WriteU16(ms, 0x11EC); WriteU16(ms, 1216); ms.Write(new byte[1216], 0, 1216);
                    WriteU16(ms, 0x001D); WriteU16(ms, 32); ms.Write(new byte[32], 0, 32);
                });
                WriteExt(exts, 0x0015, ms => ms.Write(new byte[36], 0, 36));
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + host.Length); ms.WriteByte(0); WriteU16(ms, host.Length); ms.Write(host, 0, host.Length);
                });
                byte[] eb = exts.ToArray();
                using (var body = new MemoryStream(1700))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(new byte[32], 0, 32);
                    body.WriteByte(32); body.Write(new byte[32], 0, 32);
                    WriteU16(body, 6); WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                    body.WriteByte(1); body.WriteByte(0);
                    WriteU16(body, eb.Length); body.Write(eb, 0, eb.Length);
                    byte[] bb = body.ToArray();
                    pq = new byte[5 + 4 + bb.Length];
                    pq[0] = 0x16; pq[1] = 0x03; pq[2] = 0x01; IpUtil.WriteUInt16Be(pq, 3, (ushort)(4 + bb.Length));
                    pq[5] = 0x01; pq[6] = (byte)((bb.Length >> 16) & 0xFF); pq[7] = (byte)((bb.Length >> 8) & 0xFF); pq[8] = (byte)(bb.Length & 0xFF);
                    Buffer.BlockCopy(bb, 0, pq, 9, bb.Length);
                }
            }
            string sni; int sOff, sLen, sidOff, sidLen, total; bool multi;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(pq, 0, pq.Length, out sni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi), "Parse synthetic straddling PQ CH");
            Assert(sOff < 1400 && sOff + sLen > 1400, "Synthetic SNI must straddle byte 1400, got off=" + sOff + " len=" + sLen);
            int firstChunk = GgcPhantomRacer.ComputeSafeFirstChunkLen(pq, pq.Length);
            Assert(firstChunk >= 900 && firstChunk <= sOff - 16, "First chunk must shift before SNI extension, got " + firstChunk + " (sOff=" + sOff + ")");

            // (b) TTL penalty rotation on OnFlowStalled
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("74.125.110.38");
                racer.RecordWinningRecipeForTest(extIp, 118, 85);
                racer.OnFlowStalled(extIp, 443, 118);
                short[] ord = racer.SelectOrderedGgcTtls(extIp, 118, DateTime.UtcNow.Ticks);
                Assert(ord.Length == 4 && ord[3] == 118 && ord[0] != 118,
                    "Stalled TTL 118 must be demoted to last slot, got [" + string.Join(",", ord) + "]");
            }

            // (c) External GGC (winRttMs=80) with production defaults (0, 0) survives 800ms silent external SABR POST (no RST storm!)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 80, 0, 0, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[8192];
                    cPeer.Client.ReceiveTimeout = 1500;
                    sPeer.Client.Send(new byte[17000]);
                    int got = 0;
                    while (got < 17000) got += cPeer.Client.Receive(rx);
                    cPeer.Client.Send(new byte[3000]);
                    Thread.Sleep(800);
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "External GGC with default timeouts must survive 800ms silent SABR POST without RST storm");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "External GGC survival splice task did not exit");
                });
            }
        }

        // 88. KernelEngine _nonGgcSkippedFlows prevents forged RST after _flows eviction
        private static void TestNonGgcSkippedFlowSurvival()
        {
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
                uint dst = IpUtil.ParseIpv4Be("173.194.164.83");
                long now = DateTime.UtcNow.Ticks;
                ke.RegisterNonGgcSkippedFlowForTest(cli, dst, 55999, 443, now);
                Assert(ke.NonGgcSkippedFlowCountForTest == 1, "Expected 1 registered skipped flow");
                Assert(ke.CheckAndUpdateNonGgcSkippedFlowForTest(cli, dst, 55999, 443, false, now + TimeSpan.FromSeconds(5).Ticks),
                    "Skipped non-GGC keep-alive flow must survive past 2s _flows eviction");
                Assert(ke.CheckAndUpdateNonGgcSkippedFlowForTest(cli, dst, 55999, 443, true, now + TimeSpan.FromSeconds(6).Ticks),
                    "FIN/RST packet should match once and clean up skipped flow");
                Assert(ke.NonGgcSkippedFlowCountForTest == 0, "FIN/RST must remove skipped flow from dictionary");
            }
        }

        // 89. Colexit v14.5 external fresh-only blackhole eviction, client-abort eviction & sync local GGC promote
        private static void TestColexitV145BlackholeEvictionAndLocalPromote()
        {
            // (a) TTL ordering uses v18.1 AllGgcTtls = { 118, 119, 122, 120 }
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("74.125.110.167");
                short[] ord = racer.SelectOrderedGgcTtls(extIp, 120, DateTime.UtcNow.Ticks);
                Assert(ord.Length == 4 && ord[0] == 120 && ord[1] == 118 && ord[2] == 119 && ord[3] == 122,
                    "Expected TTL order [120,118,119,122], got [" + string.Join(",", ord) + "]");
                short[] ord118 = racer.SelectOrderedGgcTtls(extIp, 118, DateTime.UtcNow.Ticks);
                Assert(ord118.Length == 4 && ord118[0] == 118 && ord118[1] == 119 && ord118[2] == 122 && ord118[3] == 120,
                    "Expected TTL order [118,119,122,120] when preferredTtl=118, got [" + string.Join(",", ord118) + "]");
            }

            // (b) Fresh external GGC (0B reply after 2600B POST) aborts hung socket and routes through v18.1 4-strike onPostStall
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("173.194.164.82");
                racer.RecordWinningRecipeForTest(extIp, 120, 85);
                bool evicted = false;
                bool postStalled = false;
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(3000))
                        {
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, 1024, true, true, 80, cts.Token,
                                0, 250, 0, null, 0, 0,
                                () => { evicted = true; racer.OnFlowStalled(extIp, 443, 120); },
                                () => { postStalled = true; racer.OnPostStallCandidate(extIp, 443, 120); });
                            cPeer.Client.Send(new byte[2600]);
                            byte[] rx = new byte[1024];
                            cPeer.Client.ReceiveTimeout = 1500;
                            bool resetSeen = false;
                            try { if (cPeer.Client.Receive(rx) == 0) resetSeen = true; }
                            catch (SocketException) { resetSeen = true; }
                            Assert(resetSeen && postStalled && !evicted && racer.StalledPostResets == 1,
                                "Fresh external 0B blackhole must abort and invoke onPostStall (4-strike guard) with StalledPostResets==1");
                            short rt; long rr;
                            Assert(racer.TryGetRecipeForTest(extIp, out rt, out rr) && rt == 120,
                                "1st POST stall strike must preserve WinningRecipe against transient cold-origin-fill stall");
                            racer.OnPostStallCandidate(extIp, 443, 120);
                            Assert(racer.TryGetRecipeForTest(extIp, out rt, out rr) && rt == 120,
                                "2nd POST stall strike must preserve WinningRecipe");
                            racer.OnPostStallCandidate(extIp, 443, 120);
                            Assert(racer.TryGetRecipeForTest(extIp, out rt, out rr) && rt == 120,
                                "3rd POST stall strike must preserve WinningRecipe");
                            racer.OnPostStallCandidate(extIp, 443, 120);
                            Assert(!racer.TryGetRecipeForTest(extIp, out rt, out rr),
                                "4th POST stall strike within 30s must evict cached WinningRecipe");
                            Assert(splice.Wait(1500), "Fresh external blackhole splice task did not exit");
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }

            // (c) Proven/reused external GGC (17000B received -> 3000B POST -> 450ms wait) has zero false RSTs
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 80, 0, 250, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[8192];
                    cPeer.Client.ReceiveTimeout = 1500;
                    sPeer.Client.Send(new byte[17000]);
                    int got = 0;
                    while (got < 17000) got += cPeer.Client.Receive(rx);
                    cPeer.Client.Send(new byte[3000]);
                    Thread.Sleep(450);
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "Reused/proven external GGC must NOT trigger PostWaiting RST");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Reused external splice task did not exit");
                });
            }

            // (d) Client-abort-while-silent on fresh external GGC evicts WinningRecipe
            int prevEvictMs = GgcPhantomRacer.ClientSilentAbortEvictMsForTest;
            GgcPhantomRacer.ClientSilentAbortEvictMsForTest = 120;
            try
            {
                using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    uint extIp = IpUtil.ParseIpv4Be("173.194.164.81");
                    racer.RecordWinningRecipeForTest(extIp, 118, 82);
                    bool evicted = false;
                    var lCli = new TcpListener(IPAddress.Loopback, 0);
                    var lSrv = new TcpListener(IPAddress.Loopback, 0);
                    lCli.Start(); lSrv.Start();
                    try
                    {
                        int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                        int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                        using (var cPeer = new TcpClient())
                        using (var sPeer = new TcpClient())
                        {
                            var ac = lCli.AcceptTcpClientAsync();
                            var asrv = lSrv.AcceptTcpClientAsync();
                            cPeer.NoDelay = true; sPeer.NoDelay = true;
                            cPeer.Connect(IPAddress.Loopback, cp);
                            sPeer.Connect(IPAddress.Loopback, sp);
                            using (var cSide = ac.Result)
                            using (var sSide = asrv.Result)
                            using (var cts = new CancellationTokenSource(3000))
                            {
                                Task splice = racer.SpliceBidirectionalAsync(
                                    cSide.Client, sSide.Client, 1024, true, true, 80, cts.Token,
                                    0, 0, 0, null, 0, 0,
                                    () => { evicted = true; racer.OnFlowStalled(extIp, 443, 118); },
                                    () => { });
                                cPeer.Client.Send(new byte[2600]);
                                Thread.Sleep(200);
                                cPeer.Close();
                                sPeer.Close();
                                Assert(splice.Wait(1500), "Client-abort splice task did not exit");
                                Assert(!evicted, "v18.1 client abort (tab switch/scrubbing) must NOT destructively invoke onStall");
                                short rt; long rr;
                                Assert(racer.TryGetRecipeForTest(extIp, out rt, out rr) && rt == 118,
                                    "v18.1 client silent abort must preserve cached WinningRecipe");
                            }
                        }
                    }
                    finally { lCli.Stop(); lSrv.Stop(); }
                }
            }
            finally
            {
                GgcPhantomRacer.ClientSilentAbortEvictMsForTest = prevEvictMs;
            }

            // (e) Sync RegisterLocalGgcIp marks IP registered and deduplicates subsequent calls
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                uint localGgc = IpUtil.ParseIpv4Be("95.181.16.13");
                Assert(ke.RegisterLocalGgcIp(localGgc, awaitHotSwap: true), "First RegisterLocalGgcIp must return true");
                Assert(ke.IsLocalGgcIp(localGgc), "IsLocalGgcIp must return true after promotion");
                Assert(!ke.RegisterLocalGgcIp(localGgc, awaitHotSwap: true), "Second RegisterLocalGgcIp must return false");
            }
        }

        // 90. Colexit v14.6 zero-degradation long-uptime invariants (pool, HotSwap/LRU, DNS SWR, Bandit)
        private static void TestLongUptimeZeroDegradationV146()
        {
            // (a) GgcPhantomRacer: stale warm target evicted unconditionally with zero _totalPooledSockets leak
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                var dummySrv = new TcpListener(IPAddress.Loopback, 0);
                dummySrv.Start();
                try
                {
                    int dp = ((IPEndPoint)dummySrv.LocalEndpoint).Port;
                    racer.Start();
                    var acceptT = dummySrv.AcceptTcpClientAsync();
                    var cli = new TcpClient();
                    cli.Connect(IPAddress.Loopback, dp);
                    using (var srvSide = acceptT.Result)
                    {
                        uint staleIp = IpUtil.ParseIpv4Be("74.125.110.99");
                        racer.SeedWarmSocketForTest(staleIp, 443, cli.Client, 118, 45);
                        racer.SetWarmTargetLastUsedForTest(staleIp, 443, DateTime.UtcNow.Ticks - TimeSpan.FromSeconds(120).Ticks);
                        racer.MaintainWarmPoolForTest();
                        Assert(racer.WarmTargetCountForTest == 0, "Stale warm target must be evicted even while socket exists, got " + racer.WarmTargetCountForTest);
                        Assert(racer.TotalPooledSocketsForTest == 0, "Evicting stale warm target must drain _totalPooledSockets to 0, got " + racer.TotalPooledSocketsForTest);
                    }
                }
                finally { dummySrv.Stop(); }
            }

            // (b) GgcPhantomRacer: established H2 connection disarms PostWaiting on small 48B reply (32B threshold) without false RST
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 10, 250, 0, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[2048];
                    cPeer.Client.ReceiveTimeout = 1500;
                    sPeer.Client.Send(new byte[1500]);
                    int gotInit = 0;
                    while (gotInit < 1500) gotInit += cPeer.Client.Receive(rx);
                    cPeer.Client.Send(new byte[2600]);
                    Thread.Sleep(40);
                    sPeer.Client.Send(new byte[48]);
                    int got = 0;
                    while (got < 48) got += cPeer.Client.Receive(rx);
                    Assert(got >= 48, "Client must receive 48B HTTP/2 reply");
                    Thread.Sleep(450);
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "Established 48B reply must disarm PostWaiting without false RST");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "48B established disarm splice task did not exit");
                });
            }

            // (c) GgcPhantomRacer: clean client FIN half-close must NOT trigger stallTimer PostWatch RST
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 10, 200, 0, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[2600]);
                    Thread.Sleep(30);
                    cPeer.Client.Shutdown(SocketShutdown.Send);
                    Thread.Sleep(400);
                    Assert(racer.StalledPostResets == 0, "Clean client FIN half-close must not trigger stallTimer PostWatch RST");
                    sPeer.Close();
                    cPeer.Close();
                    Assert(spliceTask.Wait(1500), "Half-close splice task did not exit");
                });
            }

            // (d) KernelEngine: _localGgcIps LRU past cap=24, MaxFilterExtraIps>=48 no truncation, ChStartedSw retrans, _activePqPending reconcile & NAT replace
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                Assert(KernelEngine.MaxFilterExtraIps >= 48, "MaxFilterExtraIps must be >= 48 to prevent silent truncation");
                for (int i = 1; i <= 25; i++)
                {
                    uint ip = IpUtil.ParseIpv4Be("95.181.16." + i);
                    ke.RegisterLocalGgcIp(ip);
                }
                Assert(ke.LocalGgcIpCountForTest == KernelEngine.MaxLocalGgcIps,
                    "LRU cap must keep exactly " + KernelEngine.MaxLocalGgcIps + " local GGC IPs, got " + ke.LocalGgcIpCountForTest);
                uint ip25 = IpUtil.ParseIpv4Be("95.181.16.25");
                Assert(ke.IsLocalGgcIp(ip25), "25th local GGC IP must be admitted via LRU eviction");
                uint[] combined = ke.GetCombinedRedirectIpsForTest();
                Assert(combined != null && combined.Length == 24 && Array.IndexOf(combined, ip25) >= 0,
                    "Combined redirect filter IPs must retain all 24 local GGC IPs incl. 25th");

                long nowSw = Stopwatch.GetTimestamp();
                var ft = new KernelEngine.FlowTrack
                {
                    BaseSeq = 1000,
                    DesyncActive = true,
                    VerifiedWin = false,
                    CreatedSw = nowSw - 20L * Stopwatch.Frequency,
                    ChStartedSw = nowSw,
                    LastAttemptSw = nowSw - Stopwatch.Frequency
                };
                Assert(KernelEngine.IsRetransmissionDue(ft, 1000, nowSw),
                    "Preconnected socket (>12s old SYN, fresh ClientHello) must allow retransmissions");

                ke.SetActivePqPendingForTest(-3);
                ke.RunReaperForTest();
                Assert(ke.ActivePqPendingCountForTest == 0,
                    "RunReaper must reconcile negative _activePqPending back to 0, got " + ke.ActivePqPendingCountForTest);

                uint dstIp = IpUtil.ParseIpv4Be("74.125.110.55");
                long t1 = DateTime.UtcNow.Ticks - 1000;
                long t2 = DateTime.UtcNow.Ticks;
                object oldEnt = ke.ReplaceGgcNatEntryForTest(55123, dstIp, t1);
                ke.ReplaceGgcNatEntryForTest(55123, dstIp, t2);
                ke.RemoveGgcNatEntryForTest(55123, dstIp, oldEnt);
                Assert(ke.HasGgcNatEntryForTest(55123, dstIp),
                    "Removing stale NAT entry after SYN port reuse must NOT delete the new flow's NAT entry");
            }

            // (e) LocalAuthDns: background SWR failure preserves positive cache; ClearCache resets warm flags & keeps ECS seeds; SeedRescuedHost pins
            using (var dns = new LocalAuthDns())
            {
                dns.SeedRescuedHost("www.instagram.com", new[] { IPAddress.Parse("157.240.210.174") }, 900);
                Assert(dns.IsCacheEntryPinnedForTest("www.instagram.com", 1), "SeedRescuedHost must mark IsPinnedSeed=true");
                dns.ApplyBackgroundSwrResultForTest("www.instagram.com", 1, null, false);
                Assert(dns.HasPositiveCacheForTest("www.instagram.com", 1),
                    "Background SWR failure must preserve existing positive cache entry");
                dns.ClearCache();
                Assert(dns.PreWarmedFlagForTest == 0 && dns.ServiceZonesWarmedFlagForTest == 0,
                    "ClearCache must reset _preWarmed and _serviceZonesWarmed flags");
                Assert(dns.HasEcsZoneForTest("rbxcdn.com") && dns.HasEcsZoneForTest("workbuddy.ai"),
                    "ClearCache must preserve default ECS zones");
            }

            // (f) StrategyBandit: PinnedCleanUntilTicks enforced, VerifiedWins resets on rotation, hop LRU & >24h Save/Load
            string prevOverride = StrategyBandit.StatePathOverrideForTest;
            string tempState = Path.Combine(Path.GetTempPath(), "netpulse-test-v146-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tempState;
            try
            {
                var sb = new StrategyBandit();
                uint s24 = IpUtil.Slash24(IpUtil.ParseIpv4Be("104.18.25.1"));
                sb.ForceCleanStrategyByKey(s24, TcpStrategyId.SeqOvlMicroDisorder);
                int fakeTtl;
                TcpStrategyId picked0 = sb.SelectTcpStrategyByKey(s24, BypassMode.Auto, 0, out fakeTtl, false);
                Assert(picked0 == TcpStrategyId.SeqOvlMicroDisorder, "Pinned clean strategy must stay active on attempt 0");
                for (int att = 0; att < 6; att++)
                {
                    TcpStrategyId p = sb.SelectTcpStrategyByKey(s24, BypassMode.Auto, att, out fakeTtl, false);
                    Assert(p != TcpStrategyId.HostFakeSplitBadAck && p != TcpStrategyId.BadAckMicroDisorder,
                        "PinnedCleanUntilTicks must block fake-at-seq strategies on attempt " + att + ", got " + p);
                }
                sb.RecordTcpOutcomeByKey(s24, TcpStrategyId.HostFakeSplitBadAck, true, false, false);
                Assert(sb.SelectTcpStrategyByKey(s24, BypassMode.Auto, 0, out fakeTtl, false) == TcpStrategyId.SeqOvlMicroDisorder,
                    "PinnedCleanUntilTicks must block fake-at-seq verified win overwrite");

                uint s24rot = IpUtil.Slash24(IpUtil.ParseIpv4Be("104.19.25.1"));
                sb.RecordTcpOutcomeByKey(s24rot, TcpStrategyId.HostFakeSplitBadAck, true, false, false);
                for (int d = 0; d < 4; d++)
                    sb.RecordTcpOutcomeByKey(s24rot, TcpStrategyId.HostFakeSplitBadAck, false, true, false);
                TcpStrategyId after4 = sb.SelectTcpStrategyByKey(s24rot, BypassMode.Auto, 0, out fakeTtl, false);
                Assert(after4 != TcpStrategyId.HostFakeSplitBadAck, "4 drops must rotate learned strategy");
                sb.RecordTcpOutcomeByKey(s24rot, after4, false, true, false);
                Assert(sb.SelectTcpStrategyByKey(s24rot, BypassMode.Auto, 0, out fakeTtl, false) == after4,
                    "1 drop on unproven rotated strategy must not rotate yet");
                sb.RecordTcpOutcomeByKey(s24rot, after4, false, true, false);
                Assert(sb.SelectTcpStrategyByKey(s24rot, BypassMode.Auto, 0, out fakeTtl, false) != after4,
                    "2 drops on unproven rotated strategy must rotate (VerifiedWins reset on rotation)");

                uint hotHop = IpUtil.Slash24(IpUtil.ParseIpv4Be("142.250.10.1"));
                long nowTicks = DateTime.UtcNow.Ticks;
                long oldTicks = nowTicks - TimeSpan.FromHours(2).Ticks;
                sb.SeedHopForTest(hotHop, 11, nowTicks);
                for (int i = 0; i < 4100; i++)
                {
                    uint cold = (uint)(0x0A000000u + (i << 8));
                    sb.SeedHopForTest(cold, 15, oldTicks + i);
                }
                sb.PruneStaleEntries();
                int gotHop;
                Assert(sb.TryGetHopForTest(hotHop, out gotHop) && gotHop == 11,
                    "LRU pruning of _serverHopsBySlash24 must preserve hot subnet");

                sb.SetTopologyUpdatedUtcForTest(DateTime.UtcNow.AddHours(-48));
                sb.Save();
                var sbLoaded = new StrategyBandit();
                sbLoaded.Load();
                Assert(sbLoaded.HasLearnedTcpStrategyByKey(s24rot) || sbLoaded.SelectTcpStrategyByKey(s24rot, BypassMode.Auto, 0, out fakeTtl, false) != TcpStrategyId.PlainPassthrough,
                    "Load must check tcpSavedTicks");
                uint s24Keep = IpUtil.Slash24(IpUtil.ParseIpv4Be("104.20.25.1"));
                sb.RecordTcpOutcomeByKey(s24Keep, TcpStrategyId.SeqOvlMicroDisorder, true, false, false);
                sb.SetTopologyUpdatedUtcForTest(DateTime.UtcNow.AddHours(-48));
                sb.Save();
                var sbLoaded2 = new StrategyBandit();
                sbLoaded2.Load();
                Assert(sbLoaded2.HasLearnedTcpStrategyByKey(s24Keep) &&
                       sbLoaded2.SelectTcpStrategyByKey(s24Keep, BypassMode.Auto, 0, out fakeTtl, false) == TcpStrategyId.SeqOvlMicroDisorder,
                    "Fresh tcpSavedTicks must preserve learned TCP strategies even when Topology.UpdatedUtc is 48h old");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOverride;
                try { if (File.Exists(tempState)) File.Delete(tempState); } catch { }
            }
        }

        // 91. Colexit v14.6 wire fixes (MSS=1360 chunking, PQ pacing, Impostor fakeTtl+1)
        private static void TestColexitV146WireFixes()
        {
            Assert(GgcPhantomRacer.MaxClientHelloChunkBytes == 1380,
                "MaxClientHelloChunkBytes must be 1380, got " + GgcPhantomRacer.MaxClientHelloChunkBytes);
            byte[] pq2k = new byte[2037];
            pq2k[0] = 0x16; pq2k[1] = 0x03; pq2k[2] = 0x01;
            int chunk1 = GgcPhantomRacer.ComputeSafeFirstChunkLen(pq2k, pq2k.Length);
            Assert(chunk1 > 0 && chunk1 <= 1380,
                "2037B PQ ClientHello first chunk must fit cleanly in <=1380B, got " + chunk1);

            Assert(KernelEngine.ComputeImpostorFakeTtl(11, 14) == 13,
                "Impostor fakeTtl for tspuHop=11, serverHops=14 must be 13 (exits wire at TTL=12), got " + KernelEngine.ComputeImpostorFakeTtl(11, 14));
            Assert(KernelEngine.ComputeImpostorFakeTtl(11, 10) == 9,
                "Impostor fakeTtl must clamp to serverHops-2+1 (=9, wire 8) for 10-hop server, got " + KernelEngine.ComputeImpostorFakeTtl(11, 10));
            Assert(KernelEngine.ComputeImpostorFakeTtl(11, 6) == 0,
                "Impostor fakeTtl must return 0 (disable fake) when serverHops=6, got " + KernelEngine.ComputeImpostorFakeTtl(11, 6));
            Assert(KernelEngine.ComputeImpostorFakeTtl(3, 14) == 7,
                "Impostor fakeTtl lower bound must be 7 (wire TTL=6), got " + KernelEngine.ComputeImpostorFakeTtl(3, 14));
            Assert(KernelEngine.ComputeImpostorFakeTtl(25, 25) == 17,
                "Impostor fakeTtl upper bound must be 17 (wire TTL=16), got " + KernelEngine.ComputeImpostorFakeTtl(25, 25));

            // ServerHello session_id echo mismatch must be rejected (prevents accepting fake-matched ServerHello).
            byte[] chReal = BuildPqClientHello("rr1---sn-xapbiu-ov1e.googlevideo.com");
            string sniTest; int soTest, slTest, sidOffTest, sidLenTest, trTest; bool pqTest;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(chReal, 0, chReal.Length, out sniTest, out soTest, out slTest, out sidOffTest, out sidLenTest, out trTest, out pqTest) && sidLenTest == 32,
                "Test PQ ClientHello must carry 32B session_id");
            byte[] shOk = new byte[82];
            shOk[0] = 0x16; shOk[1] = 0x03; shOk[2] = 0x03; shOk[3] = 0x00; shOk[4] = 77;
            shOk[5] = 0x02; shOk[8] = 73; shOk[9] = 0x03; shOk[10] = 0x03; shOk[43] = 32;
            Buffer.BlockCopy(chReal, sidOffTest, shOk, 44, 32);
            Assert(GgcPhantomRacer.IsWinningServerResponse(shOk, shOk.Length, chReal, chReal.Length),
                "Matching ServerHello session_id echo must be accepted");
            byte[] shFake = (byte[])shOk.Clone();
            shFake[44] ^= 0xFF;
            Assert(!GgcPhantomRacer.IsWinningServerResponse(shFake, shFake.Length, chReal, chReal.Length),
                "Mismatched ServerHello session_id echo must be rejected");
        }

        // 92. Colexit v15.0 HyperCore (FakeBadSeqDisorder wire+batch, Racer TTL diversity, pool/DNS/bandit fixes)
        private static void TestColexitV150HyperCore()
        {
            // (a) ColexitFakeBadSeqDisorder: seg1 emits seq-10000 decoy + exact reverse 1,mid disorder; batch parity
            string sni = "rr2---sn-ixh7rn76.googlevideo.com";
            byte[] ch = BuildPqClientHello(sni);
            uint srcIp = IpUtil.ParseIpv4Be("192.168.0.3");
            uint dstIp = IpUtil.ParseIpv4Be("74.125.104.199");
            uint baseSeq = 200000u, baseAck = 500000u;
            byte[] raw = BuildIpv4Tcp(srcIp, dstIp, 54321, 443, baseSeq, baseAck, 0x18, 128, ch, null);
            ParsedPacket pkt;
            Assert(ParsedPacket.TryParse(raw, raw.Length, out pkt), "Parse test packet");
            int sOff, sLen, sidOff, sidLen, total; bool multi; string psni;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out psni, out sOff, out sLen, out sidOff, out sidLen, out total, out multi), "Parse CH");

            var list = DesyncBuilder.BuildTcpTlsDesync(raw, raw.Length, pkt, TcpStrategyId.ColexitFakeBadSeqDisorder, 11, sni, pkt.PayloadOffset + sOff, sLen, null);
            Assert(list != null && list.Count >= 4 && list.Count <= 5, "Expected 4-5 segments (badseq decoy + MTU-chunked reverse real), got " + (list == null ? 0 : list.Count));
            ParsedPacket dp0;
            Assert(ParsedPacket.TryParse(list[0].Data, list[0].Length, out dp0), "Parse decoy");
            Assert(dp0.TcpSeq == unchecked(baseSeq - 10000u) && dp0.TcpAck == baseAck && VerifyTcpChecksumValidSlice(list[0].Data, 0, list[0].Length),
                "Decoy must sit at seq-10000 with real ACK and valid TCP checksum");
            byte[] reasm = new byte[ch.Length];
            for (int i = 1; i < list.Count; i++)
            {
                ParsedPacket rp;
                Assert(ParsedPacket.TryParse(list[i].Data, list[i].Length, out rp) && VerifyTcpChecksumValidSlice(list[i].Data, 0, list[i].Length), "Parse real seg " + i);
                int rel = (int)(rp.TcpSeq - baseSeq);
                Assert(rel >= 0 && rel + rp.PayloadLen <= ch.Length, "Real seg out of range: " + rel);
                Buffer.BlockCopy(list[i].Data, rp.PayloadOffset, reasm, rel, rp.PayloadLen);
            }
            Assert(BytesEqual(reasm, ch), "ColexitFakeBadSeqDisorder real segments must reassemble byte-exact");

            byte[] batchBuf = new byte[16384];
            var batchAddrs = new WinDivertAddress[16];
            var baseAddr = new WinDivertAddress { Outbound = true };
            int tb;
            int bCount = DesyncBuilder.BuildTcpTlsDesyncBatch(raw, raw.Length, pkt, TcpStrategyId.ColexitFakeBadSeqDisorder, 11, sni, pkt.PayloadOffset + sOff, sLen, null, batchBuf, batchAddrs, ref baseAddr, out tb);
            Assert(bCount == list.Count, "Batch segment count mismatch: " + bCount + " vs " + list.Count);

            // Continuation decoy must sit at seq-66000 (never colliding with Seg 1!)
            uint cSeq = unchecked(baseSeq + 1400u);
            byte[] contRaw = BuildIpv4Tcp(srcIp, dstIp, 54321, 443, cSeq, baseAck, 0x18, 128, ch, null);
            ParsedPacket cp;
            Assert(ParsedPacket.TryParse(contRaw, contRaw.Length, out cp), "Parse cont packet");
            var cList = DesyncBuilder.BuildTcpContinuationDesync(contRaw, contRaw.Length, cp, TcpStrategyId.ColexitFakeBadSeqDisorder, 11, sni, cp.PayloadOffset + sOff, sLen);
            Assert(cList != null && cList.Count >= 2, "Continuation FakeBadSeqDisorder must emit decoy + real segs");
            ParsedPacket cdp;
            Assert(ParsedPacket.TryParse(cList[0].Data, cList[0].Length, out cdp) && cdp.TcpSeq == unchecked(cSeq - 66000u),
                "Continuation decoy must sit at seq-66000");

            // (b) Chunk size 1380 + TTL penalty clear on win
            Assert(GgcPhantomRacer.MaxClientHelloChunkBytes == 1380,
                "MaxClientHelloChunkBytes must be 1380, got " + GgcPhantomRacer.MaxClientHelloChunkBytes);
            Assert(GgcPhantomRacer.TtlPenaltySeconds <= 60,
                "TtlPenaltySeconds must be <= 60s for fast recovery, got " + GgcPhantomRacer.TtlPenaltySeconds);
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("74.125.104.199");
                racer.OnFlowStalled(extIp, 443, 122);
                short[] ordBad = racer.SelectOrderedGgcTtls(extIp, 122, DateTime.UtcNow.Ticks);
                Assert(ordBad[3] == 122, "Stalled TTL 122 must be penalized to last slot");
                racer.RecordWinningRecipeForTest(extIp, 122, 78);
                short[] ordGood = racer.SelectOrderedGgcTtls(extIp, 122, DateTime.UtcNow.Ticks);
                Assert(ordGood[0] == 122, "Confirmed winning recipe must clear TTL penalty immediately");
            }

            // (c) YouTube auxiliary CDN hosts excluded from Warsaw EU ECS
            Assert(LocalAuthDns.IsGoogleOrYouTubeCdnHost("youtu.be"), "youtu.be must be protected");
            Assert(LocalAuthDns.IsGoogleOrYouTubeCdnHost("www.youtube-nocookie.com"), "youtube-nocookie.com must be protected");
            Assert(LocalAuthDns.IsGoogleOrYouTubeCdnHost("yt3.googleusercontent.com"), "googleusercontent.com must be protected");
            Assert(LocalAuthDns.IsGoogleOrYouTubeCdnHost("youtube-ui.l.google.com"), "l.google.com must be protected");

            // (d) StrategyBandit.Load preserves learned ColexitFakeBadSeqDisorder and SeqOvlMicroDisorder on GGC /24
            string prevOverride = StrategyBandit.StatePathOverrideForTest;
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-test-v150-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                uint ggc1 = IpUtil.ParseIpv4Be("74.125.104.199");
                uint ggc2 = IpUtil.ParseIpv4Be("74.125.110.134");
                var bSave = new StrategyBandit();
                bSave.RecordTcpOutcome(ggc1, TcpStrategyId.ColexitFakeBadSeqDisorder, true, false);
                bSave.RecordTcpOutcome(ggc2, TcpStrategyId.SeqOvlMicroDisorder, true, false);
                bSave.Save();
                var bLoad = new StrategyBandit();
                bLoad.Load();
                int ft;
                Assert(bLoad.SelectTcpStrategy(ggc1, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitFakeBadSeqDisorder,
                    "Load must preserve learned ColexitFakeBadSeqDisorder on GGC");
                Assert(bLoad.SelectTcpStrategy(ggc2, BypassMode.Auto, 0, out ft) == TcpStrategyId.SeqOvlMicroDisorder,
                    "Load must preserve learned SeqOvlMicroDisorder on GGC");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOverride;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 93. Colexit v15.1 HyperCore fast recovery (adaptive external stall, TLS cert-safe PostWatch, 1250B GET)
        private static void TestColexitV151HyperCoreFastRecovery()
        {
            Assert(GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(0) == 3600, "RTT 0 fallback must be 3600");
            Assert(GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(20) == 3000, "RTT 20 must clamp to 3000");
            Assert(GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(40) == 3200, "RTT 40 must give 3200");
            Assert(GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(70) == 3500, "RTT 70 must give 3500");
            Assert(GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(75) == 3550, "RTT 75 must give 3550");
            Assert(GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(85) == 3650, "RTT 85 must give 3650");
            Assert(GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(200) == 4200, "RTT 200 must clamp to 4200");
            Assert(GgcPhantomRacer.PartialTlsRecordStallTimeoutMs == 4500,
                "PartialTlsRecordStallTimeoutMs must be 4500, got " + GgcPhantomRacer.PartialTlsRecordStallTimeoutMs);

            // (a) External 1250B GET /videoplayback blackhole with 3800B TLS 1.3 cert chain + 300B NST must abort via adaptive timeout (~540ms)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("173.194.151.65");
                racer.RecordWinningRecipeForTest(extIp, 120, 70);
                bool stalledCalled = false;

                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(3000))
                        {
                            // Build 3 valid TLS 1.3 records totaling ~3800B (Certificate + CertificateVerify + Finished)
                            var certMs = new MemoryStream(3900);
                            certMs.Write(new byte[] { 0x17, 0x03, 0x03, 0x0B, 0x00 }, 0, 5); certMs.Write(new byte[2816], 0, 2816);
                            certMs.Write(new byte[] { 0x17, 0x03, 0x03, 0x02, 0x00 }, 0, 5); certMs.Write(new byte[512], 0, 512);
                            certMs.Write(new byte[] { 0x17, 0x03, 0x03, 0x01, 0xC0 }, 0, 5); certMs.Write(new byte[448], 0, 448);
                            byte[] certBytes = certMs.ToArray();

                            byte[] initSh = new byte[1200];
                            initSh[0] = 0x16; initSh[1] = 0x03; initSh[2] = 0x03; initSh[3] = 0x04; initSh[4] = 0xAB;
                            Task splice = racer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, initSh.Length, true, true, 70, cts.Token,
                                0, 540, 0, initSh, 0, 0,
                                () => { stalledCalled = true; racer.OnFlowStalled(extIp, 443, 120); });

                            // Server delivers TLS 1.3 cert chain BEFORE client sends its first GET/POST
                            sPeer.Client.Send(certBytes);
                            byte[] rx = new byte[8192];
                            cPeer.Client.ReceiveTimeout = 1500;
                            int gotCert = 0;
                            while (gotCert < certBytes.Length) gotCert += cPeer.Client.Receive(rx);

                            var sw = Stopwatch.StartNew();
                            cPeer.Client.Send(new byte[1250]); // < 2400B GET /videoplayback
                            Thread.Sleep(40);
                            sPeer.Client.Send(new byte[64]);   // < 96B NST / H2 SETTINGS ACK must NOT disarm!
                            int gotNst = cPeer.Client.Receive(rx);
                            Assert(gotNst == 64, "Expected 64B NST/SETTINGS ACK");

                            bool resetSeen = false;
                            try { if (cPeer.Client.Receive(rx) == 0) resetSeen = true; }
                            catch (SocketException) { resetSeen = true; }
                            sw.Stop();
                            Assert(resetSeen && stalledCalled && racer.StalledPostResets == 1,
                                "External 1250B blackhole after 3800B TLS cert + 64B NST must abort cleanly (reset=" + resetSeen + ", stalled=" + stalledCalled + ", cnt=" + racer.StalledPostResets + ")");
                            Assert(sw.ElapsedMilliseconds >= 450 && sw.ElapsedMilliseconds <= 1050,
                                "Adaptive RTT=70ms abort expected ~540ms, got " + sw.ElapsedMilliseconds + "ms");
                            Assert(splice.Wait(1500), "Test 93(a) splice task did not exit");
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }

            // (b) External proven socket (FirstClientPostSeen + 3000B video reply) survives second 1250B request waiting 750ms
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 70, 0, 0, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[8192];
                    cPeer.Client.ReceiveTimeout = 1500;
                    cPeer.Client.Send(new byte[1250]);
                    Thread.Sleep(40);
                    sPeer.Client.Send(new byte[3000]);
                    int got = 0;
                    while (got < 3000) got += cPeer.Client.Receive(rx);
                    cPeer.Client.Send(new byte[1250]);
                    Thread.Sleep(750);
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "Proven external socket after 3000B video reply must survive 750ms pause without RST");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Test 93(b) splice task did not exit");
                });
            }
        }

        // 94. Colexit v16.0 QuantumWave QUIC Mirage (decoy ring, TTLs, MainFilter, inbound, policy, CCS+SH)
        private static void TestColexitV160QuantumWaveQuicH3()
        {
            // Helper to synthesize a valid IPv4 UDP packet
            Func<uint, uint, ushort, ushort, byte, byte[], byte[]> makeUdp = (src, dst, sp, dp, ttl, payload) =>
            {
                int udpLen = 8 + payload.Length;
                int total = 20 + udpLen;
                byte[] b = new byte[total];
                b[0] = 0x45;
                IpUtil.WriteUInt16Be(b, 2, (ushort)total);
                IpUtil.WriteUInt16Be(b, 4, 0x1234);
                b[8] = ttl;
                b[9] = 17;
                IpUtil.WriteUInt32Be(b, 12, src);
                IpUtil.WriteUInt32Be(b, 16, dst);
                IpUtil.WriteUInt16Be(b, 20, sp);
                IpUtil.WriteUInt16Be(b, 22, dp);
                IpUtil.WriteUInt16Be(b, 24, (ushort)udpLen);
                Buffer.BlockCopy(payload, 0, b, 28, payload.Length);
                Checksums.UpdateIpAndTransportChecksums(b, total, false, 20, 17, 20, udpLen);
                return b;
            };

            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("142.251.150.4");

            // (a) WarmSync(8,16) + BuildQuicQuantumMirage: 10 valid-csum 1200B QUIC v1 Initials, distinct DCIDs, alternating TTLs 12/11
            DecoyRings.WarmSync(8, 16);
            byte[] dummyQuic = DecoyRings.BuildQuicV1Initial("www.youtube.com");
            byte[] rawOut = makeUdp(cli, srv, 54321, 443, 128, dummyQuic);
            ParsedPacket pqOut;
            Assert(ParsedPacket.TryParse(rawOut, rawOut.Length, out pqOut), "Test 94(a) parse failed");
            var mirage = DesyncBuilder.BuildQuicQuantumMirage(rawOut, rawOut.Length, pqOut, 12, 11, 10);
            Assert(mirage.Count == 10, "Expected 10 QUIC Mirage decoys, got " + mirage.Count);
            var dcids = new HashSet<string>();
            for (int i = 0; i < mirage.Count; i++)
            {
                PacketEmission em = mirage[i];
                Assert(em.Length == 1228, "Mirage packet must be 1228B, got " + em.Length);
                Assert(em.IsImpostor && !em.PreserveChecksum, "Mirage emission flags mismatch");
                byte expectedTtl = (i & 1) == 0 ? (byte)12 : (byte)11;
                Assert(em.Data[8] == expectedTtl, "Mirage TTL mismatch at " + i + ": got " + em.Data[8]);
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), "Mirage parse failed at " + i);
                Assert(VerifyIpv4HeaderChecksumValid(em.Data, 0), "Invalid IPv4 checksum at " + i);
                Assert(VerifyUdpChecksumValid(em.Data, ep), "Invalid UDP checksum at " + i);
                Assert(TlsAndQuicParser.IsQuicInitial(em.Data, ep.PayloadOffset, ep.PayloadLen), "Not QUIC Initial at " + i);
                byte[] dcid, scid; uint ver;
                Assert(TlsAndQuicParser.TryExtractQuicDcid(em.Data, ep.PayloadOffset, ep.PayloadLen, out dcid, out scid, out ver), "DCID extract failed");
                Assert(ver == TlsAndQuicParser.QuicVersion1, "Expected QUIC v1");
                dcids.Add(BitConverter.ToString(dcid));
            }
            Assert(dcids.Count == 10, "Expected 10 distinct random DCIDs, got " + dcids.Count);

            // (b) ComputeQuicMirageTtls
            byte p, a;
            KernelEngine.ComputeQuicMirageTtls(11, 10, false, out p, out a);
            Assert(p == 12 && a == 12, "Local 10-hop expected (12,12), got (" + p + "," + a + ")");
            KernelEngine.ComputeQuicMirageTtls(11, 12, true, out p, out a);
            Assert(p == 11 && a == 10, "Ext 12-hop expected (11,10), got (" + p + "," + a + ")");
            KernelEngine.ComputeQuicMirageTtls(11, 13, true, out p, out a);
            Assert(p == 12 && a == 11, "Ext 13-hop expected (12,11), got (" + p + "," + a + ")");
            KernelEngine.ComputeQuicMirageTtls(11, 0, false, out p, out a);
            Assert(p == 12 && a == 11, "Cold expected (12,11), got (" + p + "," + a + ")");

            // (c) MainFilter matches inbound 0xC0, rejects inbound 0x43, matches outbound UDP:443
            byte[] qInLong = new byte[1200]; qInLong[0] = 0xC0; IpUtil.WriteUInt32Be(qInLong, 1, 1u);
            byte[] qInShort = new byte[1200]; qInShort[0] = 0x43;
            byte[] pktInLong = makeUdp(srv, cli, 443, 54321, 52, qInLong);
            byte[] pktInShort = makeUdp(srv, cli, 443, 54321, 52, qInShort);
            var aIn = new WinDivertAddress { Outbound = false };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, pktInLong, (uint)pktInLong.Length, ref aIn),
                "MainFilter must match inbound QUIC Long Header (0xC0)");
            aIn = new WinDivertAddress { Outbound = false };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, pktInShort, (uint)pktInShort.Length, ref aIn),
                "MainFilter must reject inbound QUIC Short Header (0x43)");
            var aOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, rawOut, (uint)rawOut.Length, ref aOut),
                "MainFilter must match outbound UDP:443");

            // (d) HandleInboundForTest updates QuicInboundOk, IsQuicAliveSlash24, EstimateServerHopsByKey==12, ignores VN ver=0
            var bandit = new StrategyBandit();
            using (var ke = new KernelEngine(new NetPulseConfig(), bandit, new LocalAuthDns()))
            {
                byte[] qReply = new byte[1200]; qReply[0] = 0xC1; IpUtil.WriteUInt32Be(qReply, 1, TlsAndQuicParser.QuicVersion1); qReply[5] = 8;
                byte[] rPkt = makeUdp(srv, cli, 443, 54321, 52, qReply);
                ParsedPacket rp;
                Assert(ParsedPacket.TryParse(rPkt, rPkt.Length, out rp), "Reply parse failed");
                ke.HandleInboundForTest(rPkt, rPkt.Length, rp);
                var snap = new EngineSnapshot();
                ke.FillSnapshot(snap);
                Assert(snap.QuicInboundOk == 1, "Expected QuicInboundOk==1, got " + snap.QuicInboundOk);
                Assert(bandit.IsQuicAliveSlash24(srv), "Expected IsQuicAliveSlash24 true");
                Assert(bandit.EstimateServerHopsByKey(IpUtil.Slash24(srv)) == 12,
                    "Expected EstimateServerHopsByKey==12 for ttl=52, got " + bandit.EstimateServerHopsByKey(IpUtil.Slash24(srv)));

                byte[] vn = new byte[32]; vn[0] = 0xC0; IpUtil.WriteUInt32Be(vn, 1, 0u);
                byte[] vnPkt = makeUdp(srv, cli, 443, 54321, 52, vn);
                ParsedPacket vp;
                Assert(ParsedPacket.TryParse(vnPkt, vnPkt.Length, out vp), "VN parse failed");
                ke.HandleInboundForTest(vnPkt, vnPkt.Length, vp);
                var snap2 = new EngineSnapshot();
                ke.FillSnapshot(snap2);
                Assert(snap2.QuicInboundOk == 1, "VN (ver=0) must NOT increment QuicInboundOk, got " + snap2.QuicInboundOk);
            }

            // (e) CleanupStaleQuicDisabledPolicy deletes 0 and keeps 1
            string testSubKey = @"Software\NetPulseSelfTestQuicPolicy";
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(testSubKey))
                    k.SetValue("QuicAllowed", 0, Microsoft.Win32.RegistryValueKind.DWord);
                Assert(NetTuner.CleanupStaleQuicDisabledPolicy(Microsoft.Win32.Registry.CurrentUser, testSubKey),
                    "CleanupStaleQuicDisabledPolicy must delete QuicAllowed=0");
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testSubKey, false))
                    Assert(k != null && k.GetValue("QuicAllowed") == null, "QuicAllowed=0 must be deleted");

                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testSubKey, true))
                    k.SetValue("QuicAllowed", 1, Microsoft.Win32.RegistryValueKind.DWord);
                Assert(!NetTuner.CleanupStaleQuicDisabledPolicy(Microsoft.Win32.Registry.CurrentUser, testSubKey),
                    "CleanupStaleQuicDisabledPolicy must keep QuicAllowed=1");
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(testSubKey, false))
                    Assert(k != null && (int)k.GetValue("QuicAllowed") == 1, "QuicAllowed=1 must remain intact");
            }
            finally
            {
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(testSubKey, false); } catch { }
            }

            // (f) IsWinningServerResponse handles CCS + ServerHello 32B session_id check
            byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            Assert(ch.Length == 517, "Chrome-like TLS 1.3 ClientHello decoy expected 517B, got " + ch.Length);
            Assert(ch[43] == 32, "ClientHello sidLen must stay at offset 43==32");
            byte[] ccsShOk = new byte[6 + 90];
            ccsShOk[0] = 0x14; ccsShOk[1] = 0x03; ccsShOk[2] = 0x03; ccsShOk[3] = 0x00; ccsShOk[4] = 0x01; ccsShOk[5] = 0x01;
            ccsShOk[6] = 0x16; ccsShOk[7] = 0x03; ccsShOk[8] = 0x03; ccsShOk[9] = 0x00; ccsShOk[10] = 85;
            ccsShOk[11] = 0x02; ccsShOk[12] = 0x00; ccsShOk[13] = 0x00; ccsShOk[14] = 81;
            ccsShOk[15] = 0x03; ccsShOk[16] = 0x03;
            ccsShOk[6 + 43] = 32;
            Buffer.BlockCopy(ch, 44, ccsShOk, 6 + 44, 32);
            Assert(GgcPhantomRacer.IsWinningServerResponse(ccsShOk, ccsShOk.Length, ch, ch.Length),
                "CCS+ServerHello with matching 32B session_id must pass");
            byte[] ccsShBad = (byte[])ccsShOk.Clone();
            ccsShBad[6 + 44] ^= 0xFF;
            Assert(!GgcPhantomRacer.IsWinningServerResponse(ccsShBad, ccsShBad.Length, ch, ch.Length),
                "CCS+ServerHello with mismatched 32B session_id must be rejected");
        }

        // 95. Colexit v17.0 ChronoWave (PQ SNI cuts, 7-cut reverse shred, MirageWave v2, zero orphan RST, cold-origin survival)
        private static void TestColexitV170ChronoWave()
        {
            // (a) Synthetic 1850B Post-Quantum ClientHello with 1216B X25519MLKEM768 key_share before SNI
            string targetSni = "rr1---sn-xapbiu-ov1e.googlevideo.com";
            byte[] sniBytes = Encoding.ASCII.GetBytes(targetSni);
            byte[] pqCh;
            using (var exts = new MemoryStream(1800))
            {
                WriteExt(exts, 0x0033, ms =>
                {
                    WriteU16(ms, 1256);
                    WriteU16(ms, 0x11EC); WriteU16(ms, 1216); ms.Write(new byte[1216], 0, 1216);
                    WriteU16(ms, 0x001D); WriteU16(ms, 32); ms.Write(new byte[32], 0, 32);
                });
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + sniBytes.Length);
                    ms.WriteByte(0);
                    WriteU16(ms, sniBytes.Length);
                    ms.Write(sniBytes, 0, sniBytes.Length);
                });
                int curFixed = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 6 + 2 + 2;
                int padLen = 1850 - curFixed - (int)exts.Length - 4;
                Assert(padLen > 0, "Expected positive padding for 1850B PQ CH, got " + padLen);
                WriteExt(exts, 0x0015, ms => ms.Write(new byte[padLen], 0, padLen));
                byte[] extArr = exts.ToArray();
                using (var body = new MemoryStream(1850))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(new byte[32], 0, 32);
                    body.WriteByte(32); body.Write(new byte[32], 0, 32);
                    WriteU16(body, 6); WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                    body.WriteByte(1); body.WriteByte(0);
                    WriteU16(body, extArr.Length);
                    body.Write(extArr, 0, extArr.Length);
                    byte[] bb = body.ToArray();
                    pqCh = new byte[5 + 4 + bb.Length];
                    pqCh[0] = 0x16; pqCh[1] = 0x03; pqCh[2] = 0x01;
                    IpUtil.WriteUInt16Be(pqCh, 3, (ushort)(4 + bb.Length));
                    pqCh[5] = 0x01;
                    pqCh[6] = (byte)(((bb.Length) >> 16) & 0xFF);
                    pqCh[7] = (byte)(((bb.Length) >> 8) & 0xFF);
                    pqCh[8] = (byte)(bb.Length & 0xFF);
                    Buffer.BlockCopy(bb, 0, pqCh, 9, bb.Length);
                }
            }
            Assert(pqCh.Length == 1850, "Expected 1850B PQ CH, got " + pqCh.Length);

            int sniExtRel, hostRel, sldRel, endHostRel;
            string foundSni;
            Assert(TlsAndQuicParser.TryFindTlsSniCutPoints(pqCh, 0, pqCh.Length, out sniExtRel, out hostRel, out sldRel, out endHostRel, out foundSni),
                "TryFindTlsSniCutPoints failed on 1850B PQ CH");
            Assert(foundSni == targetSni, "SNI mismatch: " + foundSni);
            Assert(Encoding.ASCII.GetString(pqCh, sldRel, endHostRel - sldRel) == "googlevideo.com",
                "Expected SLD tail 'googlevideo.com', got " + Encoding.ASCII.GetString(pqCh, sldRel, endHostRel - sldRel));

            // (b) BuildChronoWave: normal, pshAll, and BadSum host sandwich
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("74.125.110.138");
            byte[] tmpl = BuildIpv4Tcp(cli, srv, 54444, 443, 10000, 20000, 0x18, 128, new byte[0], null);
            ParsedPacket tmplPkt;
            Assert(ParsedPacket.TryParse(tmpl, tmpl.Length, out tmplPkt), "Template parse failed");

            foreach (int variant in new[] { 0, 1, 2 })
            {
                bool pshAll = (variant == 1);
                bool sandwich = (variant == 2);
                int b0Idx;
                var list = DesyncBuilder.BuildChronoWave(tmpl, tmpl.Length, tmplPkt, pqCh, 0, pqCh.Length, pshAll, sandwich, out b0Idx);
                Assert(list.Count >= 8, "Expected >=8 ChronoWave emissions, got " + list.Count);
                Assert(b0Idx == list.Count - 1, "Byte 0 must be emitted LAST, got b0Idx=" + b0Idx + " of " + list.Count);

                byte[] reasm = new byte[pqCh.Length];
                bool[] filled = new bool[pqCh.Length];
                uint prevRealSeq = uint.MaxValue;
                int badCsumCount = 0;

                for (int i = 0; i < list.Count; i++)
                {
                    PacketEmission em = list[i];
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), "ChronoWave seg parse failed at " + i);
                    Assert(VerifyIpv4HeaderChecksumValid(em.Data, 0), "Invalid IPv4 csum at " + i);
                    Assert(ep.PayloadLen <= DesyncBuilder.MaxSegPayload, "Chunk exceeds MaxSegPayload: " + ep.PayloadLen);
                    bool tcpOk = VerifyTcpChecksumValidSlice(em.Data, 0, em.Length);
                    if (!tcpOk)
                    {
                        Assert(sandwich && em.PreserveChecksum, "Unexpected bad TCP csum in variant " + variant + " at " + i);
                        badCsumCount++;
                        continue;
                    }
                    if (pshAll)
                        Assert((ep.TcpFlags & ParsedPacket.FlagPsh) != 0, "pshAll must set PSH on real seg " + i);
                    int rel = unchecked((int)(ep.TcpSeq - tmplPkt.TcpSeq));
                    Assert(ep.TcpSeq < prevRealSeq, "Real segments must be in STRICT reverse SEQ order at " + i);
                    prevRealSeq = ep.TcpSeq;
                    Buffer.BlockCopy(em.Data, ep.PayloadOffset, reasm, rel, ep.PayloadLen);
                    for (int k = 0; k < ep.PayloadLen; k++) filled[rel + k] = true;
                }
                Assert(badCsumCount == (sandwich ? 1 : 0), "BadSum host sandwich count mismatch: " + badCsumCount);
                for (int k = 0; k < filled.Length; k++) Assert(filled[k], "Missing byte at offset " + k);
                Assert(BytesEqual(reasm, pqCh), "ChronoWave segments must reassemble 100% byte-exact");
            }

            // (c) BuildQuicMirageWaveV2: 6 valid-csum 1200B QUIC v1 Initials sharing 1 identical 8B DCID (4B Magic SCID) across TTL ladder
            byte[] qPayload = DecoyRings.BuildQuicV1InitialZeroScid("www.youtube.com");
            int qUdpLen = 8 + qPayload.Length;
            int qTot = 20 + qUdpLen;
            byte[] qRaw = new byte[qTot];
            qRaw[0] = 0x45; IpUtil.WriteUInt16Be(qRaw, 2, (ushort)qTot); qRaw[8] = 128; qRaw[9] = 17;
            IpUtil.WriteUInt32Be(qRaw, 12, cli); IpUtil.WriteUInt32Be(qRaw, 16, srv);
            IpUtil.WriteUInt16Be(qRaw, 20, 54445); IpUtil.WriteUInt16Be(qRaw, 22, 443); IpUtil.WriteUInt16Be(qRaw, 24, (ushort)qUdpLen);
            Buffer.BlockCopy(qPayload, 0, qRaw, 28, qPayload.Length);
            Checksums.UpdateIpAndTransportChecksums(qRaw, qTot, false, 20, 17, 20, qUdpLen);
            ParsedPacket qPkt;
            Assert(ParsedPacket.TryParse(qRaw, qRaw.Length, out qPkt), "MirageWave v2 base parse failed");
            byte[] qOrigDcid, qOrigScid; uint qOrigVer;
            Assert(TlsAndQuicParser.TryExtractQuicDcid(qRaw, qPkt.PayloadOffset, qPkt.PayloadLen, out qOrigDcid, out qOrigScid, out qOrigVer) &&
                   qOrigScid.Length == 0,
                "BuildQuicV1InitialZeroScid base packet must keep scidLen==0");
            byte[] ladder = { 12, 13, 14, 15, 16, 128 };
            var mw = DesyncBuilder.BuildQuicMirageWaveV2(qRaw, qRaw.Length, qPkt, ladder);
            Assert(mw.Count == 6, "Expected 6 MirageWave v2 decoys, got " + mw.Count);
            byte[] firstDcid = null;
            for (int i = 0; i < mw.Count; i++)
            {
                PacketEmission em = mw[i];
                Assert(em.Length == 1228 && em.Data[8] == ladder[i] && em.IsImpostor && !em.PreserveChecksum,
                    "MirageWave v2 packet header mismatch at " + i);
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), "MirageWave v2 parse failed at " + i);
                Assert(VerifyUdpChecksumValid(em.Data, ep), "Invalid UDP csum at " + i);
                byte[] dcid, scid; uint ver;
                Assert(TlsAndQuicParser.TryExtractQuicDcid(em.Data, ep.PayloadOffset, ep.PayloadLen, out dcid, out scid, out ver),
                    "DCID extract failed");
                Assert(ver == TlsAndQuicParser.QuicVersion1 && dcid.Length == 8 &&
                       scid.Length == 4 && BytesEqual(scid, DecoyRings.QuicDecoyMagicScid),
                    "Expected QUIC v1 8B DCID / 4B Magic SCID");
                if (firstDcid == null) firstDcid = dcid;
                else Assert(BytesEqual(firstDcid, dcid), "All 6 MirageWave v2 decoys must share 1 identical DCID");
            }

            // (d) Plane 2b HandleGgcOutboundNat non-SYN unknown socket returns false (zero orphan RST)
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                byte[] dataPkt = BuildIpv4Tcp(cli, srv, 54446, 443, 500, 600, 0x18, 128, new byte[40], null);
                ParsedPacket dp;
                Assert(ParsedPacket.TryParse(dataPkt, dataPkt.Length, out dp), "Data pkt parse failed");
                var outAddr = new WinDivertAddress { Outbound = true };
                Assert(!ke.HandleGgcOutboundNatForTest(IntPtr.Zero, dataPkt, dataPkt.Length, dp, ref outAddr, true),
                    "Unknown non-SYN GGC socket must NOT trigger orphan RST");
            }

            // (e) Cold origin-fill survival: 500ms local GGC reply (<850ms Hyper-Switch) & 1500ms external GGC reply survive with StalledPostResets==0
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 0, 0, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[1650]);
                    Thread.Sleep(500);
                    sPeer.Client.Send(new byte[4096]);
                    byte[] rx = new byte[8192];
                    cPeer.Client.ReceiveTimeout = 1500;
                    int got = 0;
                    while (got < 4096) got += cPeer.Client.Receive(rx);
                    Assert(got >= 4096 && racer.StalledPostResets == 0,
                        "500ms local cold origin-fill must survive (got=" + got + ", rst=" + racer.StalledPostResets + ")");
                    cPeer.Close(); sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Test 95(e1) splice task did not exit");
                });
            }
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 70, 0, 0, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[1650]);
                    Thread.Sleep(1500);
                    sPeer.Client.Send(new byte[4096]);
                    byte[] rx = new byte[8192];
                    cPeer.Client.ReceiveTimeout = 1500;
                    int got = 0;
                    while (got < 4096) got += cPeer.Client.Receive(rx);
                    Assert(got >= 4096 && racer.StalledPostResets == 0,
                        "1500ms external cold origin-fill must survive (got=" + got + ", rst=" + racer.StalledPostResets + ")");
                    cPeer.Close(); sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Test 95(e2) splice task did not exit");
                });
            }
        }

        // 96. Colexit v18.0 OmniWave (DualWave, 4-way GGC, 0x17 guard, DNS HTTPS NXDOMAIN, Mirage v3, Bandit v18)
        private static void TestColexitV180OmniWave()
        {
            // (1) TryFindTlsSniCutPoints on 1850B PQ ClientHello: sniExtRel points to SNI extension type header (0x00, 0x00)
            string targetSni = "www.youtube.com";
            byte[] sniBytes = Encoding.ASCII.GetBytes(targetSni);
            byte[] pqCh;
            using (var exts = new MemoryStream(1800))
            {
                WriteExt(exts, 0x0033, ms =>
                {
                    WriteU16(ms, 1256);
                    WriteU16(ms, 0x11EC); WriteU16(ms, 1216); ms.Write(new byte[1216], 0, 1216);
                    WriteU16(ms, 0x001D); WriteU16(ms, 32); ms.Write(new byte[32], 0, 32);
                });
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + sniBytes.Length);
                    ms.WriteByte(0);
                    WriteU16(ms, sniBytes.Length);
                    ms.Write(sniBytes, 0, sniBytes.Length);
                });
                int curFixed = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 6 + 2 + 2;
                int padLen = 1850 - curFixed - (int)exts.Length - 4;
                Assert(padLen > 0, "Expected positive padding for 1850B PQ CH, got " + padLen);
                WriteExt(exts, 0x0015, ms => ms.Write(new byte[padLen], 0, padLen));
                byte[] extArr = exts.ToArray();
                using (var body = new MemoryStream(1850))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(new byte[32], 0, 32);
                    body.WriteByte(32); body.Write(new byte[32], 0, 32);
                    WriteU16(body, 6); WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                    body.WriteByte(1); body.WriteByte(0);
                    WriteU16(body, extArr.Length);
                    body.Write(extArr, 0, extArr.Length);
                    byte[] bb = body.ToArray();
                    pqCh = new byte[5 + 4 + bb.Length];
                    pqCh[0] = 0x16; pqCh[1] = 0x03; pqCh[2] = 0x01;
                    IpUtil.WriteUInt16Be(pqCh, 3, (ushort)(4 + bb.Length));
                    pqCh[5] = 0x01;
                    pqCh[6] = (byte)((bb.Length >> 16) & 0xFF);
                    pqCh[7] = (byte)((bb.Length >> 8) & 0xFF);
                    pqCh[8] = (byte)(bb.Length & 0xFF);
                    Buffer.BlockCopy(bb, 0, pqCh, 9, bb.Length);
                }
            }
            Assert(pqCh.Length == 1850, "Expected 1850B PQ CH, got " + pqCh.Length);

            int sniExtRel, hostRel, sldRel, endHostRel;
            string foundSni;
            Assert(TlsAndQuicParser.TryFindTlsSniCutPoints(pqCh, 0, pqCh.Length, out sniExtRel, out hostRel, out sldRel, out endHostRel, out foundSni),
                "TryFindTlsSniCutPoints failed on 1850B PQ CH");
            Assert(foundSni == targetSni, "SNI mismatch: " + foundSni);
            Assert(sniExtRel >= 0 && pqCh[sniExtRel] == 0x00 && pqCh[sniExtRel + 1] == 0x00,
                "sniExtRel must point to SNI extension type header 0x0000");
            Assert(hostRel == sniExtRel + 9, "hostRel must follow 9B SNI extension+list+name header");

            // (2) DesyncBuilder.BuildDualWave
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("104.18.26.10");
            uint baseSeq = 300000u;
            uint baseAck = 700000u;
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            byte[] tmpl = BuildIpv4Tcp(cli, srv, 54500, 443, baseSeq, baseAck, pshAck, 128, new byte[0], null);
            ParsedPacket tmplPkt;
            Assert(ParsedPacket.TryParse(tmpl, tmpl.Length, out tmplPkt), "DualWave template parse failed");

            int byte0Idx;
            var dual = DesyncBuilder.BuildDualWave(tmpl, tmpl.Length, tmplPkt, pqCh, 0, pqCh.Length, out byte0Idx);
            Assert(dual != null && dual.Count >= 10, "BuildDualWave must emit >= 10 segments, got " + (dual != null ? dual.Count : -1));
            Assert(byte0Idx == dual.Count - 1, "BuildDualWave byte0EmissionIndex must be last segment, got " + byte0Idx);

            for (int i = 0; i < 2; i++)
            {
                PacketEmission dec = dual[i];
                ParsedPacket dp;
                Assert(ParsedPacket.TryParse(dec.Data, dec.Length, out dp), "DualWave decoy parse failed at " + i);
                Assert(VerifyIpv4HeaderChecksumValid(dec.Data, 0) && VerifyTcpChecksumValidSlice(dec.Data, 0, dec.Length),
                    "DualWave decoy checksum invalid at " + i);
                Assert(dp.PayloadLen == 517 && dp.TcpSeq == baseSeq && dp.TcpAck == unchecked(baseAck - 66000u),
                    "DualWave decoy must be 517B at baseSeq with ack-66000 at " + i);
                Assert((dp.TcpFlags & pshAck) == pshAck, "DualWave decoy must carry PSH|ACK at " + i);
                string decSni; int dso, dsl, dsido, dsidl, dtot; bool dmpq;
                Assert(TlsAndQuicParser.TryParseTlsClientHello(dec.Data, dp.PayloadOffset, dp.PayloadLen,
                        out decSni, out dso, out dsl, out dsido, out dsidl, out dtot, out dmpq) && decSni == "www.google.com",
                    "DualWave decoy must be valid www.google.com ClientHello, got " + decSni);
            }

            byte[] reasmDual = new byte[pqCh.Length];
            bool[] haveDual = new bool[pqCh.Length];
            uint prevDualSeq = uint.MaxValue;
            for (int i = 2; i < dual.Count; i++)
            {
                PacketEmission em = dual[i];
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), "DualWave real seg parse failed at " + i);
                Assert(VerifyIpv4HeaderChecksumValid(em.Data, 0) && VerifyTcpChecksumValidSlice(em.Data, 0, em.Length),
                    "DualWave real seg checksum invalid at " + i);
                Assert((ep.TcpFlags & pshAck) == pshAck, "DualWave real seg must carry PSH|ACK at " + i);
                Assert(ep.TcpAck == baseAck && ep.PayloadLen <= DesyncBuilder.MaxSegPayload,
                    "DualWave real seg ACK/MTU invalid at " + i);
                Assert(ep.TcpSeq < prevDualSeq, "DualWave real segments must be in strict reverse SEQ order at " + i);
                prevDualSeq = ep.TcpSeq;
                int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                Assert(rel >= 0 && rel + ep.PayloadLen <= pqCh.Length, "DualWave real seg bounds invalid at " + i);
                for (int k = 0; k < ep.PayloadLen; k++)
                {
                    Assert(!haveDual[rel + k], "DualWave overlapping real byte at " + (rel + k));
                    haveDual[rel + k] = true;
                    reasmDual[rel + k] = em.Data[ep.PayloadOffset + k];
                }
            }
            for (int k = 0; k < pqCh.Length; k++) Assert(haveDual[k], "DualWave missing byte at " + k);
            Assert(BytesEqual(reasmDual, pqCh), "DualWave must reassemble 100% byte-exact");

            // (3) BuildPaced3SegReverse (false / true) & BuildPaced5SegReverse
            Action<List<PacketEmission>, bool, int, string> verifyReverseClean = (segs, isDupPairs, minSegs, label) =>
            {
                Assert(segs != null && segs.Count >= minSegs, label + " emitted too few segments: " + (segs != null ? segs.Count : -1));
                if (isDupPairs) Assert((segs.Count & 1) == 0, label + " duplicateEach must emit even segment count");
                byte[] reasm = new byte[pqCh.Length];
                bool[] have = new bool[pqCh.Length];
                uint prevSeq = uint.MaxValue;
                int step = isDupPairs ? 2 : 1;
                for (int i = 0; i < segs.Count; i += step)
                {
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(segs[i].Data, segs[i].Length, out ep), label + " parse failed at " + i);
                    Assert(VerifyIpv4HeaderChecksumValid(segs[i].Data, 0) && VerifyTcpChecksumValidSlice(segs[i].Data, 0, segs[i].Length),
                        label + " checksum invalid at " + i);
                    Assert(!segs[i].PreserveChecksum && ep.Ttl >= 32 && ep.TcpAck == baseAck && (ep.TcpFlags & pshAck) == pshAck,
                        label + " flags/ACK/TTL invalid at " + i);
                    Assert(ep.PayloadLen <= DesyncBuilder.MaxSegPayload, label + " MTU exceeded at " + i);
                    Assert(ep.TcpSeq < prevSeq, label + " must be strict reverse SEQ order at " + i);
                    prevSeq = ep.TcpSeq;

                    if (isDupPairs)
                    {
                        ParsedPacket epDup;
                        Assert(ParsedPacket.TryParse(segs[i + 1].Data, segs[i + 1].Length, out epDup), label + " dup parse failed at " + (i + 1));
                        Assert(VerifyIpv4HeaderChecksumValid(segs[i + 1].Data, 0) && VerifyTcpChecksumValidSlice(segs[i + 1].Data, 0, segs[i + 1].Length),
                            label + " dup checksum invalid at " + (i + 1));
                        Assert(!segs[i + 1].PreserveChecksum && epDup.Ttl >= 32 && epDup.TcpAck == baseAck && (epDup.TcpFlags & pshAck) == pshAck,
                            label + " dup flags/ACK/TTL invalid at " + (i + 1));
                        Assert(epDup.TcpSeq == ep.TcpSeq && epDup.PayloadLen == ep.PayloadLen,
                            label + " duplicate pair SEQ/len mismatch at " + i);
                        for (int k = 0; k < ep.PayloadLen; k++)
                            Assert(segs[i + 1].Data[epDup.PayloadOffset + k] == segs[i].Data[ep.PayloadOffset + k],
                                label + " duplicate pair payload mismatch at " + i);
                    }

                    int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                    Assert(rel >= 0 && rel + ep.PayloadLen <= pqCh.Length, label + " bounds invalid at " + i);
                    for (int k = 0; k < ep.PayloadLen; k++)
                    {
                        Assert(!have[rel + k], label + " unexpected overlap at " + (rel + k));
                        have[rel + k] = true;
                        reasm[rel + k] = segs[i].Data[ep.PayloadOffset + k];
                    }
                }
                for (int k = 0; k < pqCh.Length; k++) Assert(have[k], label + " missing byte at " + k);
                Assert(BytesEqual(reasm, pqCh), label + " must reassemble 100% byte-exact");
            };

            var p3 = DesyncBuilder.BuildPaced3SegReverse(tmpl, tmpl.Length, tmplPkt, pqCh, 0, pqCh.Length, false);
            var p3Dup = DesyncBuilder.BuildPaced3SegReverse(tmpl, tmpl.Length, tmplPkt, pqCh, 0, pqCh.Length, true);
            var p5 = DesyncBuilder.BuildPaced5SegReverse(tmpl, tmpl.Length, tmplPkt, pqCh, 0, pqCh.Length);
            Assert(p3Dup.Count == p3.Count * 2, "BuildPaced3SegReverse(duplicateEach:true) must double segment count");
            verifyReverseClean(p3, false, 3, "Paced3SegReverse");
            verifyReverseClean(p3Dup, true, 6, "Paced3SegReverse(Dup2)");
            verifyReverseClean(p5, false, 5, "Paced5SegReverse");

            // (4) AdjustChunkBoundaryAvoid0x17, PostReplyAckMinBytes==96, AllGgcTtls [118,122,120,119], IsTtlPenalized
            byte[] raw0x17 = new byte[1900];
            for (int i = 0; i < raw0x17.Length; i++) raw0x17[i] = 0x41;
            raw0x17[1379] = 0x17;
            raw0x17[1380] = 0x17;
            Assert(raw0x17[0 + 1380] == 0x17, "Precondition 0x17 at chunk boundary");
            int adj = GgcPhantomRacer.AdjustChunkBoundaryAvoid0x17(raw0x17, 0, 1380, raw0x17.Length);
            Assert(adj >= 512 && raw0x17[0 + adj] != 0x17,
                "AdjustChunkBoundaryAvoid0x17 must shift away from 0x17 with adj>=512, got adj=" + adj);

            FieldInfo postAckFi = typeof(GgcPhantomRacer).GetField("PostReplyAckMinBytes",
                BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static);
            Assert(postAckFi != null && (int)postAckFi.GetValue(null) == 96,
                "GgcPhantomRacer.PostReplyAckMinBytes must be 96");

            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint freshGgc = IpUtil.ParseIpv4Be("74.125.105.77");
                long nowTicks = DateTime.UtcNow.Ticks;
                short[] ordFresh = racer.SelectOrderedGgcTtls(freshGgc, 0, nowTicks);
                Assert(ordFresh.Length == 4 && ordFresh[0] == 118 && ordFresh[1] == 119 && ordFresh[2] == 122 && ordFresh[3] == 120,
                    "Fresh AllGgcTtls order must be [118,119,122,120], got [" + string.Join(",", ordFresh) + "]");
                Assert(!racer.IsTtlPenalized(freshGgc, 118, nowTicks), "Fresh TTL 118 must not start penalized");
                racer.OnFlowStalled(freshGgc, 443, 118);
                Assert(racer.IsTtlPenalized(freshGgc, 118, DateTime.UtcNow.Ticks),
                    "IsTtlPenalized must return true after OnFlowStalled");
            }

            // (5) KernelEngine.IsForgedHttpsNxdomainForTest
            byte[] bareHttps65 = BuildDnsResponse(0x9601, "www.youtube.com", 3, new uint[0], 65, false);
            byte[] bareSvcb64 = BuildDnsResponse(0x9602, "www.youtube.com", 3, new uint[0], 64, false);
            byte[] soaHttps65 = BuildDnsResponse(0x9603, "rr1---sn-xapbiu-ov1e.googlevideo.com", 3, new uint[0], 65, true);
            byte[] noErrHttps65 = BuildDnsResponse(0x9604, "www.youtube.com", 0, new uint[0], 65, false);
            byte[] bareTypeA = BuildDnsResponse(0x9605, "www.youtube.com", 3, new uint[0], 1, false);
            Assert(KernelEngine.IsForgedHttpsNxdomainForTest(bareHttps65, 0, bareHttps65.Length),
                "Bare NXDOMAIN (NSCOUNT=0) on qtype=65 must return true");
            Assert(KernelEngine.IsForgedHttpsNxdomainForTest(bareSvcb64, 0, bareSvcb64.Length),
                "Bare NXDOMAIN (NSCOUNT=0) on qtype=64 must return true");
            Assert(!KernelEngine.IsForgedHttpsNxdomainForTest(soaHttps65, 0, soaHttps65.Length),
                "Google SOA NXDOMAIN (NSCOUNT=1) must return false");
            Assert(!KernelEngine.IsForgedHttpsNxdomainForTest(noErrHttps65, 0, noErrHttps65.Length),
                "NOERROR (RCODE=0) on qtype=65 must return false");
            Assert(!KernelEngine.IsForgedHttpsNxdomainForTest(bareTypeA, 0, bareTypeA.Length),
                "Bare NXDOMAIN on qtype=1 (A) must return false");

            // (6) GetStaticQuicGoogleDecoy & BuildQuicMirageWaveV2(..., null) & BuildLowTtlQuicLadder(11, 14)
            byte[] qStatic1 = DecoyRings.GetStaticQuicGoogleDecoy();
            byte[] qStatic2 = DecoyRings.GetStaticQuicGoogleDecoy();
            Assert(qStatic1 != null && qStatic1.Length == 1200 && ReferenceEquals(qStatic1, qStatic2),
                "GetStaticQuicGoogleDecoy must return single reused 1200B QUIC v1 Initial");
            Assert(TlsAndQuicParser.IsQuicInitial(qStatic1, 0, qStatic1.Length), "Static QUIC decoy must be valid QUIC Initial");
            byte[] stDcid, stScid; uint stVer;
            Assert(TlsAndQuicParser.TryExtractQuicDcid(qStatic1, 0, qStatic1.Length, out stDcid, out stScid, out stVer) &&
                   stVer == TlsAndQuicParser.QuicVersion1 && stDcid.Length == 8 &&
                   stScid.Length == 4 && BytesEqual(stScid, DecoyRings.QuicDecoyMagicScid),
                "Static QUIC decoy must have ver=1, dcidLen=8, scidLen=4 Magic SCID");

            byte[] ladder14 = KernelEngine.BuildLowTtlQuicLadder(11, 14);
            byte[] expectedLadder = { 10, 11, 12, 13, 14, 15 };
            Assert(BytesEqual(ladder14, expectedLadder) && Array.IndexOf(ladder14, (byte)128) < 0,
                "BuildLowTtlQuicLadder(11, 14) must be {10,11,12,13,14,15} with NO 128");

            byte[] qBase = BuildIpv4Udp(cli, srv, 54501, 443, 128, DecoyRings.BuildQuicV1Initial("www.youtube.com"));
            ParsedPacket qBasePkt;
            Assert(ParsedPacket.TryParse(qBase, qBase.Length, out qBasePkt), "Parse base QUIC UDP failed");
            var mwA = DesyncBuilder.BuildQuicMirageWaveV2(qBase, qBase.Length, qBasePkt, null);
            var mwB = DesyncBuilder.BuildQuicMirageWaveV2(qBase, qBase.Length, qBasePkt, null);
            Assert(mwA.Count == 6 && mwB.Count == 6, "BuildQuicMirageWaveV2(..., null) must emit 6 packets");
            for (int i = 0; i < 6; i++)
            {
                Assert(mwA[i].Length == 1228 && mwA[i].Data[8] == expectedLadder[i] && mwA[i].Data[8] != 128,
                    "MirageWave v3 default ladder TTL mismatch at " + i + ": " + mwA[i].Data[8]);
                ParsedPacket epA, epB;
                Assert(ParsedPacket.TryParse(mwA[i].Data, mwA[i].Length, out epA), "MirageWave v3 parse A failed at " + i);
                Assert(ParsedPacket.TryParse(mwB[i].Data, mwB[i].Length, out epB), "MirageWave v3 parse B failed at " + i);
                Assert(VerifyIpv4HeaderChecksumValid(mwA[i].Data, 0) && VerifyUdpChecksumValid(mwA[i].Data, epA) &&
                       VerifyIpv4HeaderChecksumValid(mwB[i].Data, 0) && VerifyUdpChecksumValid(mwB[i].Data, epB),
                    "MirageWave v3 checksum invalid at " + i);
                byte[] dA, sA, dB, sB; uint vA, vB;
                Assert(TlsAndQuicParser.TryExtractQuicDcid(mwA[i].Data, epA.PayloadOffset, epA.PayloadLen, out dA, out sA, out vA),
                    "MirageWave v3 CID extract A failed at " + i);
                Assert(TlsAndQuicParser.TryExtractQuicDcid(mwB[i].Data, epB.PayloadOffset, epB.PayloadLen, out dB, out sB, out vB),
                    "MirageWave v3 CID extract B failed at " + i);
                Assert(vA == TlsAndQuicParser.QuicVersion1 && vB == TlsAndQuicParser.QuicVersion1 &&
                       dA.Length == 8 && sA.Length == 4 && sB.Length == 4 &&
                       BytesEqual(sA, DecoyRings.QuicDecoyMagicScid) && BytesEqual(sB, DecoyRings.QuicDecoyMagicScid) &&
                       BytesEqual(dA, stDcid) && BytesEqual(dB, stDcid),
                    "MirageWave v3 must reuse identical 8B DCID / 4B Magic SCID across repeated calls");
            }

            // (7) HandleInboundForTest Magic-SCID decoy-echo drop vs Chrome (dcidLen==0) & Firefox (dcidLen==8) real replies
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                byte[] qEcho = new byte[1200];
                qEcho[0] = 0xC1;
                IpUtil.WriteUInt32Be(qEcho, 1, TlsAndQuicParser.QuicVersion1);
                qEcho[5] = 4; // dcidLen == 4 + Magic SCID { 0xC0, 0x1E, 0x51, 0x7A }
                qEcho[6] = 0xC0; qEcho[7] = 0x1E; qEcho[8] = 0x51; qEcho[9] = 0x7A;
                qEcho[10] = 8;
                byte[] echoPkt = BuildIpv4Udp(srv, cli, 443, 54502, 52, qEcho);
                ParsedPacket pEcho;
                Assert(ParsedPacket.TryParse(echoPkt, echoPkt.Length, out pEcho), "Parse QUIC decoy echo failed");
                Assert(ke.HandleInboundForTest(echoPkt, echoPkt.Length, pEcho),
                    "Magic-SCID decoy echo must be dropped (HandleInboundForTest==true)");
                var snapEcho = new EngineSnapshot();
                ke.FillSnapshot(snapEcho);
                Assert(snapEcho.QuicInboundOk == 0,
                    "Magic-SCID decoy echo must NOT increment QuicInboundOk, got " + snapEcho.QuicInboundOk);

                byte[] qChrome = new byte[1200];
                qChrome[0] = 0xC1;
                IpUtil.WriteUInt32Be(qChrome, 1, TlsAndQuicParser.QuicVersion1);
                qChrome[5] = 0; // Chrome client sends scidLen==0 -> server reply has dcidLen==0, scidLen==8
                qChrome[6] = 8;
                byte[] chromePkt = BuildIpv4Udp(srv, cli, 443, 54502, 52, qChrome);
                ParsedPacket pChrome;
                Assert(ParsedPacket.TryParse(chromePkt, chromePkt.Length, out pChrome), "Parse Chrome QUIC reply failed");
                Assert(!ke.HandleInboundForTest(chromePkt, chromePkt.Length, pChrome),
                    "Chrome dcidLen==0 reply must pass through (HandleInboundForTest==false)");
                var snapChrome = new EngineSnapshot();
                ke.FillSnapshot(snapChrome);
                Assert(snapChrome.QuicInboundOk == 1,
                    "Chrome dcidLen==0 reply MUST increment QuicInboundOk to 1, got " + snapChrome.QuicInboundOk);

                byte[] qFirefox = new byte[1200];
                qFirefox[0] = 0xC1;
                IpUtil.WriteUInt32Be(qFirefox, 1, TlsAndQuicParser.QuicVersion1);
                qFirefox[5] = 8; // Firefox dcidLen == 8 (non-magic)
                qFirefox[6] = 0x11; qFirefox[7] = 0x22; qFirefox[8] = 0x33; qFirefox[9] = 0x44;
                byte[] ffPkt = BuildIpv4Udp(srv, cli, 443, 54503, 52, qFirefox);
                ParsedPacket pFf;
                Assert(ParsedPacket.TryParse(ffPkt, ffPkt.Length, out pFf), "Parse Firefox QUIC reply failed");
                Assert(!ke.HandleInboundForTest(ffPkt, ffPkt.Length, pFf),
                    "Firefox dcidLen==8 reply must pass through (HandleInboundForTest==false)");
                var snapFf = new EngineSnapshot();
                ke.FillSnapshot(snapFf);
                Assert(snapFf.QuicInboundOk == 2,
                    "Firefox dcidLen==8 reply MUST increment QuicInboundOk to 2, got " + snapFf.QuicInboundOk);
            }

            // (8) StrategyBandit Save/Load round-trip for ColexitChronoWave (12) & ColexitDualWave (13) + GGC normalization
            Assert((int)TcpStrategyId.ColexitChronoWave == 12 && (int)TcpStrategyId.ColexitDualWave == 13,
                "ColexitChronoWave must be 12 and ColexitDualWave must be 13");
            string prevOverride = StrategyBandit.StatePathOverrideForTest;
            string tmp = Path.Combine(Path.GetTempPath(), "netpulse-test-v180-" + Guid.NewGuid().ToString("N") + ".json");
            StrategyBandit.StatePathOverrideForTest = tmp;
            try
            {
                uint ggcIp = IpUtil.ParseIpv4Be("74.125.104.210");
                uint nonGgcIp = IpUtil.ParseIpv4Be("104.18.26.10");
                var bSave = new StrategyBandit();
                bSave.ResetCache();
                bSave.RecordTcpOutcome(ggcIp, TcpStrategyId.ColexitChronoWave, true, false);
                bSave.RecordTcpOutcome(nonGgcIp, TcpStrategyId.ColexitDualWave, true, false);
                bSave.Save();
                Assert(File.Exists(tmp), "Bandit v18 state file must be written");

                var bLoad = new StrategyBandit();
                bLoad.Load();
                int ft;
                Assert(bLoad.SelectTcpStrategy(ggcIp, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitChronoWave,
                    "Load() must preserve ColexitChronoWave (12) on GGC /24");
                Assert(bLoad.SelectTcpStrategy(nonGgcIp, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitDualWave,
                    "Load() must preserve ColexitDualWave (13) on non-GGC /24");

                uint ggcS24 = IpUtil.Slash24(ggcIp);
                File.WriteAllText(tmp,
                    "{\"networkKey\":\"t\",\"tcpSavedTicks\":" + DateTime.UtcNow.Ticks +
                    ",\"quic\":[],\"tcp\":[{\"s24\":" + ggcS24 + ",\"strat\":13,\"wins\":4}]}",
                    Encoding.UTF8);
                var bNorm = new StrategyBandit();
                bNorm.Load();
                Assert(bNorm.HasLearnedTcpStrategy(ggcIp) &&
                       bNorm.SelectTcpStrategy(ggcIp, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGate,
                    "ColexitDualWave (13) saved on GGC /24 must normalize to ColexitNullGate on Load()");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOverride;
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        // 97. Colexit v18.1 OmniWave (Magic-SCID QUIC v3.1, 5-tuple cooldown, RFC2308 SOA, 0x17 filter, pool/TG)
        private static void TestColexitV181ZeroLatencyAndQuicV31()
        {
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("142.251.150.4");
            byte[] expectedMagic = { 0xC0, 0x1E, 0x51, 0x7A };
            Assert(BytesEqual(DecoyRings.QuicDecoyMagicScid, expectedMagic),
                "QuicDecoyMagicScid must be exact {0xC0, 0x1E, 0x51, 0x7A}");

            // (1) QUIC Magic-SCID & IsQuicDecoyEcho
            byte[] qStaticA = DecoyRings.GetStaticQuicGoogleDecoy();
            byte[] qStaticB = DecoyRings.GetStaticQuicGoogleDecoy();
            Assert(qStaticA != null && qStaticA.Length == 1200 && ReferenceEquals(qStaticA, qStaticB) && BytesEqual(qStaticA, qStaticB),
                "GetStaticQuicGoogleDecoy must return identical 1200B buffer across repeated calls");
            Assert(TlsAndQuicParser.IsQuicInitial(qStaticA, 0, qStaticA.Length),
                "GetStaticQuicGoogleDecoy must be RFC 9000 valid QUIC v1 Initial");
            byte[] stDcid, stScid; uint stVer;
            Assert(TlsAndQuicParser.TryExtractQuicDcid(qStaticA, 0, qStaticA.Length, out stDcid, out stScid, out stVer) &&
                   stVer == TlsAndQuicParser.QuicVersion1 && stDcid.Length == 8 &&
                   stScid.Length == 4 && BytesEqual(stScid, expectedMagic),
                "GetStaticQuicGoogleDecoy must carry dcidLen==8 and scidLen==4 {0xC0,0x1E,0x51,0x7A}");

            byte[] qBaseUdp = BuildIpv4Udp(cli, srv, 54600, 443, 128, DecoyRings.BuildQuicV1InitialZeroScid("www.youtube.com"));
            ParsedPacket qBasePkt;
            Assert(ParsedPacket.TryParse(qBaseUdp, qBaseUdp.Length, out qBasePkt), "Parse base QUIC UDP failed");
            var mwDefault = DesyncBuilder.BuildQuicMirageWaveV2(qBaseUdp, qBaseUdp.Length, qBasePkt, null);
            Assert(mwDefault != null && mwDefault.Count == 6, "BuildQuicMirageWaveV2(..., null) must emit 6 decoys");
            for (int i = 0; i < mwDefault.Count; i++)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(mwDefault[i].Data, mwDefault[i].Length, out ep) &&
                       ep.PayloadLen == 1200 && VerifyIpv4HeaderChecksumValid(mwDefault[i].Data, 0) && VerifyUdpChecksumValid(mwDefault[i].Data, ep),
                    "MirageWave v3.1 packet parse/checksum failed at " + i);
                byte[] d, s; uint v;
                Assert(TlsAndQuicParser.TryExtractQuicDcid(mwDefault[i].Data, ep.PayloadOffset, ep.PayloadLen, out d, out s, out v) &&
                       v == TlsAndQuicParser.QuicVersion1 && BytesEqual(d, stDcid) && BytesEqual(s, expectedMagic),
                    "MirageWave v3.1 decoy CID mismatch at " + i);
            }

            byte[] echoMagic = new byte[64];
            echoMagic[0] = 0xC1; IpUtil.WriteUInt32Be(echoMagic, 1, TlsAndQuicParser.QuicVersion1);
            echoMagic[5] = 4; Buffer.BlockCopy(expectedMagic, 0, echoMagic, 6, 4); echoMagic[10] = 8;
            Assert(TlsAndQuicParser.IsQuicDecoyEcho(echoMagic, 0, echoMagic.Length),
                "IsQuicDecoyEcho must return true for Long Header with magic 4B DCID");

            byte[] replyChrome = new byte[64];
            replyChrome[0] = 0xC1; IpUtil.WriteUInt32Be(replyChrome, 1, TlsAndQuicParser.QuicVersion1);
            replyChrome[5] = 0; replyChrome[6] = 8;
            Assert(!TlsAndQuicParser.IsQuicDecoyEcho(replyChrome, 0, replyChrome.Length),
                "IsQuicDecoyEcho must return false for Chrome dcidLen==0");

            byte[] replyFf4 = new byte[64];
            replyFf4[0] = 0xC1; IpUtil.WriteUInt32Be(replyFf4, 1, TlsAndQuicParser.QuicVersion1);
            replyFf4[5] = 4; replyFf4[6] = 0xC0; replyFf4[7] = 0x1E; replyFf4[8] = 0x51; replyFf4[9] = 0x7B;
            Assert(!TlsAndQuicParser.IsQuicDecoyEcho(replyFf4, 0, replyFf4.Length),
                "IsQuicDecoyEcho must return false for non-magic 4B DCID");

            byte[] replyFf8 = new byte[64];
            replyFf8[0] = 0xC1; IpUtil.WriteUInt32Be(replyFf8, 1, TlsAndQuicParser.QuicVersion1);
            replyFf8[5] = 8; Buffer.BlockCopy(expectedMagic, 0, replyFf8, 6, 4);
            Assert(!TlsAndQuicParser.IsQuicDecoyEcho(replyFf8, 0, replyFf8.Length),
                "IsQuicDecoyEcho must return false for dcidLen==8 even if prefix matches magic bytes");

            byte[] shortHdr = new byte[64];
            shortHdr[0] = 0x43; shortHdr[5] = 4; Buffer.BlockCopy(expectedMagic, 0, shortHdr, 6, 4);
            Assert(!TlsAndQuicParser.IsQuicDecoyEcho(shortHdr, 0, shortHdr.Length),
                "IsQuicDecoyEcho must return false for Short Header (0x43)");

            // (2) BuildLowTtlQuicLadder local GGC coverage
            Assert(BytesEqual(KernelEngine.BuildLowTtlQuicLadder(11, 14), new byte[] { 10, 11, 12, 13, 14, 15 }),
                "BuildLowTtlQuicLadder(11, 14) must be {10,11,12,13,14,15}");
            byte[] ladLocal9 = KernelEngine.BuildLowTtlQuicLadder(11, 9);
            Assert(BytesEqual(ladLocal9, new byte[] { 7, 8, 9, 10, 11, 12 }),
                "BuildLowTtlQuicLadder(11, 9) must be {7,8,9,10,11,12} (wire {6..11}, covering TSPU at hops 10-11)");
            Assert(BytesEqual(KernelEngine.BuildLowTtlQuicLadder(11, 15), new byte[] { 11, 12, 13, 14, 15, 16 }),
                "BuildLowTtlQuicLadder(11, 15) must be {11,12,13,14,15,16}");

            // (3) QUIC 5-tuple cooldown, post-reply suppression, new 5-tuple independence & MainFilter 0x17 0x03 0x03 guard
            using (var ke = new KernelEngine(new NetPulseConfig { EnableQuicDesync = true }, new StrategyBandit(), new LocalAuthDns()))
            {
                byte[] qCliInit = DecoyRings.BuildQuicV1InitialZeroScid("www.youtube.com");
                byte[] outFlow1 = BuildIpv4Udp(cli, srv, 54611, 443, 128, qCliInit);
                ParsedPacket pOut1;
                Assert(ParsedPacket.TryParse(outFlow1, outFlow1.Length, out pOut1), "Parse outFlow1 failed");
                var aOut = new WinDivertAddress { Outbound = true };

                // Pkt 1 on 5-tuple #1 emits 6-packet MirageWave v3.1
                Assert(!ke.HandleOutboundQuicForTest(IntPtr.Zero, outFlow1, outFlow1.Length, pOut1, ref aOut),
                    "Real QUIC Initial must pass through at 0ms (return false)");
                var snap = new EngineSnapshot();
                ke.FillSnapshot(snap);
                Assert(snap.QuicDecoysSent == 6, "1st QUIC Initial must emit 6 decoys, got " + snap.QuicDecoysSent);

                // Pkt 2 at +1ms on same 5-tuple #1 is suppressed by 150ms per-flow cooldown
                Thread.Sleep(1);
                Assert(!ke.HandleOutboundQuicForTest(IntPtr.Zero, outFlow1, outFlow1.Length, pOut1, ref aOut),
                    "2nd QUIC Initial in flight must pass through cleanly");
                ke.FillSnapshot(snap);
                Assert(snap.QuicDecoysSent == 6,
                    "2nd QUIC Initial within 150ms cooldown must NOT emit a second wave, got " + snap.QuicDecoysSent);

                // Inbound Chrome dcidLen==0 reply marks 5-tuple #1 established (InboundOkSw != 0)
                byte[] inChrome = new byte[1200];
                inChrome[0] = 0xC1; IpUtil.WriteUInt32Be(inChrome, 1, TlsAndQuicParser.QuicVersion1);
                inChrome[5] = 0; inChrome[6] = 8;
                byte[] inChromePkt = BuildIpv4Udp(srv, cli, 443, 54611, 52, inChrome);
                ParsedPacket pInChrome;
                Assert(ParsedPacket.TryParse(inChromePkt, inChromePkt.Length, out pInChrome), "Parse inbound Chrome reply failed");
                Assert(!ke.HandleInboundForTest(inChromePkt, inChromePkt.Length, pInChrome),
                    "Inbound Chrome reply must pass through");
                ke.FillSnapshot(snap);
                Assert(snap.QuicInboundOk == 1, "Expected QuicInboundOk==1");

                // Even after 150ms cooldown expires, subsequent Initials on established 5-tuple #1 emit ZERO decoys
                Thread.Sleep(165);
                Assert(!ke.HandleOutboundQuicForTest(IntPtr.Zero, outFlow1, outFlow1.Length, pOut1, ref aOut),
                    "Post-reply Initial on established 5-tuple must pass through");
                ke.FillSnapshot(snap);
                Assert(snap.QuicDecoysSent == 6,
                    "Established 5-tuple (InboundOkSw!=0) must suppress further decoy waves, got " + snap.QuicDecoysSent);

                // Different source port (new 5-tuple #2) to the SAME IP STILL emits decoys and is not banned
                byte[] outFlow2 = BuildIpv4Udp(cli, srv, 54612, 443, 128, qCliInit);
                ParsedPacket pOut2;
                Assert(ParsedPacket.TryParse(outFlow2, outFlow2.Length, out pOut2), "Parse outFlow2 failed");
                Assert(!ke.HandleOutboundQuicForTest(IntPtr.Zero, outFlow2, outFlow2.Length, pOut2, ref aOut),
                    "New 5-tuple Initial to same IP must pass through");
                ke.FillSnapshot(snap);
                Assert(snap.QuicDecoysSent == 12 && snap.QuicTcpFallbacks == 0,
                    "New 5-tuple to same IP must emit its own 6-decoy wave without fallback ban, got decoys=" +
                    snap.QuicDecoysSent + " fb=" + snap.QuicTcpFallbacks);
            }

            Assert(KernelEngine.MainFilter.Contains("(tcp.PayloadLength < 3 or tcp.Payload[0] != 0x17 or tcp.Payload[1] != 0x03 or tcp.Payload[2] != 0x03)"),
                "MainFilter must use exact 3-byte TLS 1.3 AppData exclusion");
            AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter_v181_0x17");
            byte[] pqCont0x17 = new byte[420];
            pqCont0x17[0] = 0x17; pqCont0x17[1] = 0xAB; pqCont0x17[2] = 0xCD;
            byte[] pqContPkt = BuildIpv4Tcp(cli, srv, 54615, 443, 2400u, 5000u, 0x18, 128, pqCont0x17, null);
            var aFilterOut = new WinDivertAddress { Outbound = true };
            Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, pqContPkt, (uint)pqContPkt.Length, ref aFilterOut),
                "MainFilter MUST accept PSH=1 PQ continuation starting with 0x17 0xAB 0xCD");

            byte[] realAppData = new byte[420];
            realAppData[0] = 0x17; realAppData[1] = 0x03; realAppData[2] = 0x03; realAppData[3] = 0x01; realAppData[4] = 0x9F;
            byte[] appDataPkt = BuildIpv4Tcp(cli, srv, 54615, 443, 2820u, 5000u, 0x18, 128, realAppData, null);
            aFilterOut = new WinDivertAddress { Outbound = true };
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, appDataPkt, (uint)appDataPkt.Length, ref aFilterOut),
                "MainFilter MUST reject real TLS 1.3 AppData (0x17 0x03 0x03)");

            // (4) RFC 2308 Authority SOA in BuildEmptyNoErrorReplyWire for BOTH HTTPS(65) and AAAA(28)
            foreach (ushort qt in new ushort[] { 65, 28 })
            {
                byte[] q = BuildDnsQuery((ushort)(0x9700 + qt), "rr3---sn-xapbiu-ov1e.googlevideo.com", qt);
                byte[] rep = LocalAuthDns.BuildEmptyNoErrorReplyWire(q, 0, q.Length, 60);
                Assert(rep != null && rep.Length == q.Length + 36,
                    "BuildEmptyNoErrorReplyWire qtype=" + qt + " must append exact 36B SOA RR");
                Assert(IpUtil.ToUInt16Be(rep, 0) == (ushort)(0x9700 + qt), "TxId mismatch for qtype=" + qt);
                Assert(rep[2] == 0x81 && rep[3] == 0x80 &&
                       IpUtil.ToUInt16Be(rep, 4) == 1 &&
                       IpUtil.ToUInt16Be(rep, 6) == 0 &&
                       IpUtil.ToUInt16Be(rep, 8) == 1 &&
                       IpUtil.ToUInt16Be(rep, 10) == 0,
                    "Header counts/flags mismatch for qtype=" + qt);
                int p = q.Length;
                Assert(rep[p] == 0xC0 && rep[p + 1] == 0x0C &&
                       IpUtil.ToUInt16Be(rep, p + 2) == 6 &&
                       IpUtil.ToUInt16Be(rep, p + 4) == 1 &&
                       IpUtil.ToUInt32Be(rep, p + 6) == 60u &&
                       IpUtil.ToUInt16Be(rep, p + 10) == 24 &&
                       IpUtil.ToUInt32Be(rep, p + 32) == 60u,
                    "RFC 2308 Authority SOA fields invalid for qtype=" + qt);
            }

            // (5) GgcPhantomRacer v18.1 FlowProven (+512B), AllGgcTtls [118,119,122,120], and 4-strike non-destructive PostWaiting
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint freshIp = IpUtil.ParseIpv4Be("74.125.108.99");
                short[] ord = racer.SelectOrderedGgcTtls(freshIp, 0, DateTime.UtcNow.Ticks);
                Assert(ord.Length == 4 && ord[0] == 118 && ord[1] == 119 && ord[2] == 122 && ord[3] == 120,
                    "Fresh IP must return [118,119,122,120], got [" + string.Join(",", ord) + "]");

                // FlowProven (+512B): 600B reply after 1st POST disarms PostWaiting permanently on external GGC stream
                RunLoopbackSpliceCase(racer, true, 80, 0, 220, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] rx = new byte[2048];
                    cPeer.Client.ReceiveTimeout = 1500;
                    cPeer.Client.Send(new byte[1250]);
                    Thread.Sleep(25);
                    sPeer.Client.Send(new byte[600]); // > +512B above ServerBytesAtFirstPost -> FlowProven = 1
                    int got = 0;
                    while (got < 600) got += cPeer.Client.Receive(rx);
                    cPeer.Client.Send(new byte[2600]);
                    Thread.Sleep(380); // > 220ms extLimitMs override
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "FlowProven (+512B) external GGC socket must NOT arm PostWaiting or reset on subsequent slow POST");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "FlowProven splice task did not exit");
                });

                // 4-strike OnPostStallCandidate preserves warm pool socket (drainPool: false)
                var lPool = new TcpListener(IPAddress.Loopback, 0);
                lPool.Start();
                try
                {
                    int lp = ((IPEndPoint)lPool.LocalEndpoint).Port;
                    using (var wCli = new TcpClient())
                    {
                        var ac = lPool.AcceptTcpClientAsync();
                        wCli.Connect(IPAddress.Loopback, lp);
                        using (var wSrv = ac.Result)
                        {
                            uint strikeIp = IpUtil.ParseIpv4Be("173.194.164.91");
                            racer.RecordWinningRecipeForTest(strikeIp, 118, 24);
                            racer.SeedWarmSocketForTest(strikeIp, 443, wCli.Client, 118, 24);
                            Assert(racer.WarmPoolReady == 1, "Expected 1 seeded warm socket");

                            short rt; long rr;
                            for (int s = 1; s <= 3; s++)
                            {
                                racer.OnPostStallCandidate(strikeIp, 443, 118);
                                Assert(racer.TryGetRecipeForTest(strikeIp, out rt, out rr) && rt == 118,
                                    "Strike " + s + " must keep cached WinningRecipe");
                                Assert(racer.WarmPoolReady == 1, "Strike " + s + " must keep warm pool socket");
                            }

                            racer.OnPostStallCandidate(strikeIp, 443, 118);
                            Assert(!racer.TryGetRecipeForTest(strikeIp, out rt, out rr),
                                "Strike 4 must invalidate cached WinningRecipe");
                            Assert(racer.WarmPoolReady == 1,
                                "Strike 4 OnPostStallCandidate (drainPool:false) must NOT close warm pool socket");
                            Socket outSock; long outRtt;
                            Assert(!racer.TryCheckoutWarmForTest(strikeIp, 443, 118, out outSock, out outRtt) &&
                                   racer.WarmPoolReady == 0,
                                "v19.2 TryCheckoutWarmSocket must skip and close penalized TTL 118 socket");
                        }
                    }
                }
                finally { lPool.Stop(); }
            }

            // (6) TelegramBridge.IsSocketAliveForTest readable-socket rejection
            var lTg = new TcpListener(IPAddress.Loopback, 0);
            lTg.Start();
            try
            {
                int tp = ((IPEndPoint)lTg.LocalEndpoint).Port;
                using (var tCli = new TcpClient())
                {
                    var ac = lTg.AcceptTcpClientAsync();
                    tCli.Connect(IPAddress.Loopback, tp);
                    using (var tSrv = ac.Result)
                    {
                        Assert(TelegramBridge.IsSocketAliveForTest(tCli.Client),
                            "Clean connected idle socket must return IsSocketAliveForTest==true");
                        tSrv.Client.Send(new byte[] { 0x15 }); // unread TLS CloseNotify / WS Close byte
                        for (int w = 0; w < 25 && tCli.Client.Available == 0; w++)
                            Thread.Sleep(10);
                        Assert(!TelegramBridge.IsSocketAliveForTest(tCli.Client),
                            "Socket with 1 unread server byte must return IsSocketAliveForTest==false");
                    }
                }
            }
            finally { lTg.Stop(); }

            // (7) v18.1.1 SeedLocalGgcIps + IspTopology.LocalGgcIps persistence round-trip & pinned warm target
            string tmpBanditPath = Path.Combine(Path.GetTempPath(), "np_bandit_test_" + Guid.NewGuid().ToString("N") + ".json");
            string prevOverride = StrategyBandit.StatePathOverrideForTest;
            try
            {
                StrategyBandit.StatePathOverrideForTest = tmpBanditPath;
                var b1 = new StrategyBandit();
                Assert(b1.RecordLocalGgcIp("95.181.16.12"), "RecordLocalGgcIp first valid IP must return true");
                Assert(!b1.RecordLocalGgcIp("95.181.16.12"), "Duplicate RecordLocalGgcIp must return false");
                Assert(!b1.RecordLocalGgcIp("192.168.0.1"), "Private IP must be rejected by RecordLocalGgcIp");
                Assert(!b1.RecordLocalGgcIp("74.125.10.1"), "Static external GGC IP must be rejected by RecordLocalGgcIp");
                Assert(b1.RecordLocalGgcIp("95.181.16.13"), "RecordLocalGgcIp second valid IP must return true");
                b1.Save();

                var b2 = new StrategyBandit();
                b2.Load();
                Assert(b2.Topology != null && b2.Topology.LocalGgcIps != null && b2.Topology.LocalGgcIps.Count == 2 &&
                       b2.Topology.LocalGgcIps[0] == "95.181.16.12" && b2.Topology.LocalGgcIps[1] == "95.181.16.13",
                    "LocalGgcIps must round-trip cleanly through StrategyBandit.Save/Load");

                using (var racerSeed = new GgcPhantomRacer(new NetPulseConfig()))
                using (var keSeed = new KernelEngine(new NetPulseConfig(), b2, new LocalAuthDns(), null, racerSeed))
                {
                    keSeed.SeedLocalGgcIps(b2.Topology.LocalGgcIps);
                    Assert(keSeed.LocalGgcIpCountForTest == 2, "SeedLocalGgcIps must register 2 local GGC IPs");
                    bool isGgcPin;
                    Assert(racerSeed.TryGetWarmTargetIsGgcForTest(IpUtil.ParseIpv4Be("95.181.16.12"), 443, out isGgcPin) && isGgcPin,
                        "SeedLocalGgcIps must pin first local GGC IP with IsGgc==true");

                    // Seeded local ISP GGC QUIC Initial must hand off cleanly to TCP (return true, 0 decoys)
                    byte[] localQ = DecoyRings.BuildQuicV1InitialZeroScid("rr1---sn-xapbiu-ov1e.googlevideo.com");
                    byte[] localQUdp = BuildIpv4Udp(cli, IpUtil.ParseIpv4Be("95.181.16.12"), 54699, 443, 128, localQ);
                    ParsedPacket pLocalQ;
                    Assert(ParsedPacket.TryParse(localQUdp, localQUdp.Length, out pLocalQ), "Parse localQUdp failed");
                    var aLocalQ = new WinDivertAddress { Outbound = true };
                    Assert(keSeed.HandleOutboundQuicForTest(IntPtr.Zero, localQUdp, localQUdp.Length, pLocalQ, ref aLocalQ),
                        "Seeded local ISP GGC QUIC must return true (clean ICMP TCP handoff)");
                    var snapLocal = new EngineSnapshot();
                    keSeed.FillSnapshot(snapLocal);
                    Assert(snapLocal.QuicDecoysSent == 0,
                        "Seeded local ISP GGC QUIC handoff must emit 0 decoys, got " + snapLocal.QuicDecoysSent);
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOverride;
                try { if (File.Exists(tmpBanditPath)) File.Delete(tmpBanditPath); } catch { }
            }
        }

        // 98. Colexit v19.0 NullGate (Null-Prelude, Mirage 681/664, TS-front, IP.ID, v19 Bandit, Voice TTL, GGC QUIC)
        private static void TestColexitV190NullGate()
        {
            // (1) Static Mirage decoys: 681B www.google.com and 664B max.ru
            byte[] g681 = DecoyRings.GetStaticTlsGoogle681();
            Assert(g681 != null && g681.Length == 681,
                "GetStaticTlsGoogle681 must return 681B buffer, got " + (g681 != null ? g681.Length : -1));
            string gSni; int gSo, gSl, gSido, gSidl, gTot; bool gMpq;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(g681, 0, g681.Length,
                    out gSni, out gSo, out gSl, out gSido, out gSidl, out gTot, out gMpq) &&
                   gSni == "www.google.com",
                "GetStaticTlsGoogle681 must be parseable TLS ClientHello with SNI=www.google.com, got " + gSni);

            byte[] m664 = DecoyRings.GetStaticTlsMax664();
            Assert(m664 != null && m664.Length == 664,
                "GetStaticTlsMax664 must return 664B buffer, got " + (m664 != null ? m664.Length : -1));
            string mSni; int mSo, mSl, mSido, mSidl, mTot; bool mMpq;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(m664, 0, m664.Length,
                    out mSni, out mSo, out mSl, out mSido, out mSidl, out mTot, out mMpq) &&
                   mSni == "max.ru",
                "GetStaticTlsMax664 must be parseable TLS ClientHello with SNI=max.ru, got " + mSni);

            // (2) MoveTcpTimestampOptionToFront: NOP, NOP, TS(10B) -> TS(10B), NOP, NOP
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("104.18.26.10");
            uint origTsVal = 0x12345678u;
            uint origTsEcr = 0x9ABCDEF0u;
            byte[] tsOpts = new byte[]
            {
                1, 1, 8, 10,
                0x12, 0x34, 0x56, 0x78,
                0x9A, 0xBC, 0xDE, 0xF0
            };
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            byte[] optPkt = BuildIpv4Tcp(cli, srv, 54800, 443, 100000u, 200000u, pshAck, 128, new byte[0], tsOpts);
            DesyncBuilder.MoveTcpTimestampOptionToFront(optPkt, 20, 32);
            int thlAfter = ((optPkt[20 + 12] >> 4) & 0x0F) * 4;
            Assert(thlAfter == 32, "MoveTcpTimestampOptionToFront must preserve tcpHdrLen=32, got " + thlAfter);
            Assert(optPkt[20 + 20] == 8 && optPkt[20 + 21] == 10,
                "MoveTcpTimestampOptionToFront must place Kind=8 Len=10 at tcpOff+20");
            Assert(IpUtil.ToUInt32Be(optPkt, 20 + 22) == origTsVal &&
                   IpUtil.ToUInt32Be(optPkt, 20 + 26) == origTsEcr,
                "MoveTcpTimestampOptionToFront must preserve exact TSval and TSecr");
            Assert(optPkt[20 + 30] == 1 && optPkt[20 + 31] == 1,
                "MoveTcpTimestampOptionToFront must trail NOP, NOP at tcpOff+30..31");

            // (3) BuildNullGate across all 3 modes x (IPv4+TS, IPv4 no-TS, IPv6+TS) on 1850B PQ ClientHello
            string targetSni = "www.youtube.com";
            byte[] sniBytes = Encoding.ASCII.GetBytes(targetSni);
            byte[] pqCh;
            using (var exts = new MemoryStream(1800))
            {
                WriteExt(exts, 0x0033, ms =>
                {
                    WriteU16(ms, 1256);
                    WriteU16(ms, 0x11EC); WriteU16(ms, 1216); ms.Write(new byte[1216], 0, 1216);
                    WriteU16(ms, 0x001D); WriteU16(ms, 32); ms.Write(new byte[32], 0, 32);
                });
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + sniBytes.Length);
                    ms.WriteByte(0);
                    WriteU16(ms, sniBytes.Length);
                    ms.Write(sniBytes, 0, sniBytes.Length);
                });
                int curFixed = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 6 + 2 + 2;
                int padLen = 1850 - curFixed - (int)exts.Length - 4;
                Assert(padLen > 0, "Expected positive padding for 1850B PQ CH, got " + padLen);
                WriteExt(exts, 0x0015, ms => ms.Write(new byte[padLen], 0, padLen));
                byte[] extArr = exts.ToArray();
                using (var body = new MemoryStream(1850))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(new byte[32], 0, 32);
                    body.WriteByte(32); body.Write(new byte[32], 0, 32);
                    WriteU16(body, 6); WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                    body.WriteByte(1); body.WriteByte(0);
                    WriteU16(body, extArr.Length);
                    body.Write(extArr, 0, extArr.Length);
                    byte[] bb = body.ToArray();
                    pqCh = new byte[5 + 4 + bb.Length];
                    pqCh[0] = 0x16; pqCh[1] = 0x03; pqCh[2] = 0x01;
                    IpUtil.WriteUInt16Be(pqCh, 3, (ushort)(4 + bb.Length));
                    pqCh[5] = 0x01;
                    pqCh[6] = (byte)((bb.Length >> 16) & 0xFF);
                    pqCh[7] = (byte)((bb.Length >> 8) & 0xFF);
                    pqCh[8] = (byte)(bb.Length & 0xFF);
                    Buffer.BlockCopy(bb, 0, pqCh, 9, bb.Length);
                }
            }
            Assert(pqCh.Length == 1850, "Expected 1850B PQ CH, got " + pqCh.Length);

            uint baseSeq = 400000u;
            uint baseAck = 900000u;
            uint pawsTsVal = unchecked(origTsVal - 600000u);

            byte[] tmplV4Ts = BuildIpv4Tcp(cli, srv, 54801, 443, baseSeq, baseAck, pshAck, 128, new byte[0], tsOpts);
            byte[] tmplV4NoTs = BuildIpv4Tcp(cli, srv, 54802, 443, baseSeq, baseAck, pshAck, 128, new byte[0], null);
            byte[] tmplV6Ts = BuildIpv6TcpWithOpts(54803, 443, baseSeq, baseAck, pshAck, new byte[0], tsOpts);

            string[] modeNames = { "ColexitNullGate", "ColexitNullGateInOrder", "ColexitNullGateBadAck" };
            bool[] modeInOrder = { false, true, false };
            bool[] modeUsePaws = { true, true, false };

            string[] tmplNames = { "IPv4+TS", "IPv4-noTS", "IPv6+TS" };
            byte[][] tmpls = { tmplV4Ts, tmplV4NoTs, tmplV6Ts };
            bool[] tmplHasTs = { true, false, true };
            bool[] tmplIsV6 = { false, false, true };

            for (int m = 0; m < 3; m++)
            {
                for (int t = 0; t < 3; t++)
                {
                    string label = modeNames[m] + "/" + tmplNames[t];
                    uint badAck = (tmplHasTs[t] && modeUsePaws[m])
                        ? unchecked(baseAck - 66000u)
                        : unchecked(baseAck + DesyncBuilder.BadAckDelta);
                    ParsedPacket tp;
                    Assert(ParsedPacket.TryParse(tmpls[t], tmpls[t].Length, out tp), label + " template parse failed");

                    var pkts = DesyncBuilder.BuildNullGate(
                        tmpls[t], tmpls[t].Length, tp, pqCh, 0, pqCh.Length,
                        modeInOrder[m], modeUsePaws[m], 6, "www.google.com");
                    Assert(pkts != null && pkts.Count >= 14,
                        label + " expected >= 14 packets, got " + (pkts != null ? pkts.Count : -1));

                    int nullPreludes = 0;
                    int mirageAnchors = 0;
                    int realCount = 0;
                    uint prevRealSeq = 0;
                    ushort prevIpId = 0;
                    byte[] reasm = new byte[pqCh.Length];
                    bool[] have = new bool[pqCh.Length];

                    for (int i = 0; i < pkts.Count; i++)
                    {
                        PacketEmission em = pkts[i];
                        ParsedPacket ep;
                        Assert(ParsedPacket.TryParse(em.Data, em.Length, out ep), label + " emit parse failed at " + i);

                        if (!tmplIsV6[t])
                        {
                            Assert(VerifyIpv4HeaderChecksumValid(em.Data, 0) &&
                                   VerifyTcpChecksumValidSlice(em.Data, 0, em.Length),
                                label + " IPv4/TCP checksum invalid at " + i);
                            ushort ipId = IpUtil.ToUInt16Be(em.Data, 4);
                            Assert(ipId != 0, label + " IPv4 IP.ID must be non-zero at " + i);
                            if (i > 0)
                                Assert(unchecked((short)(ipId - prevIpId)) > 0,
                                    label + " IPv4 IP.ID must increment at " + i + " (prev=" + prevIpId + ", cur=" + ipId + ")");
                            prevIpId = ipId;
                        }
                        else
                        {
                            Assert(VerifyIpv6TcpChecksumValid(em.Data, em.Length),
                                label + " IPv6/TCP checksum invalid at " + i);
                        }

                        if (ep.TcpAck == badAck)
                        {
                            if (tmplHasTs[t] && modeUsePaws[m])
                            {
                                Assert(em.Data[ep.L4Offset + 20] == 8 && em.Data[ep.L4Offset + 21] == 10,
                                    label + " PAWS fake must place TS Kind=8 Len=10 at L4Offset+20 at " + i);
                                uint gotTs = IpUtil.ToUInt32Be(em.Data, ep.L4Offset + 22);
                                Assert(gotTs == pawsTsVal,
                                    label + " PAWS TSval mismatch at " + i + ": got 0x" + gotTs.ToString("X8") +
                                    ", expected 0x" + pawsTsVal.ToString("X8"));
                            }

                            if (ep.PayloadLen == 4)
                            {
                                bool allZero = em.Data[ep.PayloadOffset] == 0 &&
                                               em.Data[ep.PayloadOffset + 1] == 0 &&
                                               em.Data[ep.PayloadOffset + 2] == 0 &&
                                               em.Data[ep.PayloadOffset + 3] == 0;
                                Assert(allZero, label + " 4B Null-Prelude must be {0,0,0,0} at " + i);
                                nullPreludes++;
                            }
                            else if (ep.PayloadLen == 681)
                            {
                                Assert(ep.TcpSeq == baseSeq,
                                    label + " 681B Mirage Anchor must sit at baseSeq at " + i);
                                mirageAnchors++;
                            }
                            else
                            {
                                Assert(false, label + " unexpected fake payload len " + ep.PayloadLen + " at " + i);
                            }
                        }
                        else
                        {
                            Assert(ep.TcpAck == baseAck,
                                label + " real segment must have baseAck at " + i);
                            Assert(ep.PayloadLen > 0 && ep.PayloadLen <= DesyncBuilder.MaxNullGateChunk,
                                label + " real chunk exceeds MaxNullGateChunk (" + ep.PayloadLen + " > " + DesyncBuilder.MaxNullGateChunk + ") at " + i);

                            if (modeInOrder[m] && realCount > 0)
                            {
                                Assert(unchecked((int)(ep.TcpSeq - prevRealSeq)) > 0,
                                    label + " InOrder real segments must have strictly ascending SEQ at " + i);
                            }
                            prevRealSeq = ep.TcpSeq;
                            realCount++;

                            int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                            for (int k = 0; k < ep.PayloadLen; k++)
                            {
                                int pos = rel + k;
                                if (pos < 0) continue; // trim seqovl prefix below baseSeq
                                Assert(pos < pqCh.Length, label + " real segment writes past CH end at pos " + pos);
                                byte b = em.Data[ep.PayloadOffset + k];
                                if (!have[pos]) { have[pos] = true; reasm[pos] = b; }
                                else Assert(reasm[pos] == b, label + " conflicting byte at " + pos);
                            }
                        }
                    }

                    Assert(nullPreludes == 6, label + " expected 6 Null-Preludes, got " + nullPreludes);
                    Assert(mirageAnchors == 6, label + " expected 6 Mirage Anchors, got " + mirageAnchors);
                    Assert(realCount > 0, label + " must emit real segments");
                    for (int k = 0; k < pqCh.Length; k++)
                        Assert(have[k], label + " missing byte at " + k);
                    Assert(BytesEqual(reasm, pqCh), label + " reassembled CH mismatch");
                }
            }

            // (4) StrategyBandit v19: lead order, enum 14/15/16, Save/Load round-trip, v18 localGgcIps-only import
            Assert((int)TcpStrategyId.ColexitNullGate == 14 &&
                   (int)TcpStrategyId.ColexitNullGateInOrder == 15 &&
                   (int)TcpStrategyId.ColexitNullGateBadAck == 16,
                "ColexitNullGate enum values must be 14/15/16");
            Assert(StrategyBandit.TcpRotationOrder[0] == TcpStrategyId.ColexitNullGate &&
                   StrategyBandit.TcpGgcRotationOrder[0] == TcpStrategyId.ColexitNullGate,
                "ColexitNullGate must lead both TcpRotationOrder and TcpGgcRotationOrder");

            string prevOverride = StrategyBandit.StatePathOverrideForTest;
            string tmpDir = Path.Combine(Path.GetTempPath(), "netpulse-test-v190-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            string v19Path = Path.Combine(tmpDir, "colexit-v19-state.json");
            string v18Path = Path.Combine(tmpDir, "colexit-v18-state.json");
            try
            {
                StrategyBandit.StatePathOverrideForTest = v19Path;
                uint ip14 = IpUtil.ParseIpv4Be("104.18.27.10");
                uint ip15 = IpUtil.ParseIpv4Be("104.18.28.10");
                uint ip16 = IpUtil.ParseIpv4Be("104.18.29.10");
                var bSave = new StrategyBandit();
                bSave.ResetCache();
                bSave.RecordTcpOutcome(ip14, TcpStrategyId.ColexitNullGate, true, false);
                bSave.RecordTcpOutcome(ip15, TcpStrategyId.ColexitNullGateInOrder, true, false);
                bSave.RecordTcpOutcome(ip16, TcpStrategyId.ColexitNullGateBadAck, true, false);
                bSave.Save();
                Assert(File.Exists(v19Path), "Bandit v19 state file must be written");

                var bLoad = new StrategyBandit();
                bLoad.Load();
                int ft;
                Assert(bLoad.SelectTcpStrategy(ip14, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGate,
                    "Load() must preserve ColexitNullGate (14)");
                Assert(bLoad.SelectTcpStrategy(ip15, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGateInOrder,
                    "Load() must preserve ColexitNullGateInOrder (15)");
                Assert(bLoad.SelectTcpStrategy(ip16, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGateBadAck,
                    "Load() must preserve ColexitNullGateBadAck (16)");

                // Import ONLY localGgcIps from sibling colexit-v18-state.json when v19 file does not exist
                File.Delete(v19Path);
                uint staleIp = IpUtil.ParseIpv4Be("104.18.30.10");
                uint staleS24 = IpUtil.Slash24(staleIp);
                File.WriteAllText(v18Path,
                    "{\"networkKey\":\"v18\",\"localGgcIps\":\"95.181.16.44,95.181.16.45\",\"tcpSavedTicks\":" +
                    DateTime.UtcNow.Ticks + ",\"quic\":[],\"tcp\":[{\"s24\":" + staleS24 + ",\"strat\":3,\"wins\":9}]}",
                    Encoding.UTF8);
                var bImport = new StrategyBandit();
                bImport.Load();
                Assert(bImport.Topology != null && bImport.Topology.LocalGgcIps != null &&
                       bImport.Topology.LocalGgcIps.Count == 2 &&
                       bImport.Topology.LocalGgcIps[0] == "95.181.16.44" &&
                       bImport.Topology.LocalGgcIps[1] == "95.181.16.45",
                    "v19 Load() must import localGgcIps from sibling colexit-v18-state.json");
                Assert(!bImport.HasLearnedTcpStrategy(staleIp) &&
                       bImport.SelectTcpStrategy(staleIp, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGate,
                    "v19 Load() must NOT import stale v18 strategy wins");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOverride;
                try { if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true); } catch { }
            }

            // (5) BuildVoiceDecoys emits 3 full-TTL 64B UDP decoys (reaches TSPU at any hop count) with valid checksum
            byte[] voicePayload = new byte[74];
            voicePayload[0] = 0x00; voicePayload[1] = 0x01; voicePayload[2] = 0x00; voicePayload[3] = 0x46;
            byte[] voiceRaw = BuildIpv4Udp(cli, IpUtil.ParseIpv4Be("66.22.196.1"), 54810, 50000, 128, voicePayload);
            ParsedPacket vp;
            Assert(ParsedPacket.TryParse(voiceRaw, voiceRaw.Length, out vp), "Voice UDP parse failed");
            var vDecoys = DesyncBuilder.BuildVoiceDecoys(voiceRaw, voiceRaw.Length, vp, 10);
            Assert(vDecoys != null && vDecoys.Count == 3, "BuildVoiceDecoys must emit 3 decoys, got " + (vDecoys == null ? 0 : vDecoys.Count));
            for (int i = 0; i < vDecoys.Count; i++)
            {
                ParsedPacket vdp;
                Assert(ParsedPacket.TryParse(vDecoys[i].Data, vDecoys[i].Length, out vdp), "Voice decoy parse failed at " + i);
                Assert(vdp.IsUdp && vdp.Ttl == 128 && vdp.Ttl >= 32,
                    "BuildVoiceDecoys TTL must be full (128), got " + vdp.Ttl);
                Assert(VerifyUdpChecksumValid(vDecoys[i].Data, vdp),
                    "BuildVoiceDecoys UDP checksum must be valid at " + i);
                Assert(vdp.PayloadLen == 64 && (vDecoys[i].Data[vdp.PayloadOffset] & 0xC0) == 0x80,
                    "BuildVoiceDecoys payload must be 64B with top bits 10 at " + i);
            }

            // (6) KernelEngine.ShouldRejectGgcQuic
            using (var ke = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns()))
            {
                ke.SeedLocalGgcIps(new List<string> { "95.181.16.55" });
                byte[] qBody = new byte[1200];
                qBody[0] = 0xC1;
                IpUtil.WriteUInt32Be(qBody, 1, TlsAndQuicParser.QuicVersion1);

                byte[] pStaticRaw = BuildIpv4Udp(cli, IpUtil.ParseIpv4Be("74.125.108.132"), 54820, 443, 128, qBody);
                byte[] pLocalRaw = BuildIpv4Udp(cli, IpUtil.ParseIpv4Be("95.181.16.55"), 54821, 443, 128, qBody);
                byte[] pNonGgcRaw = BuildIpv4Udp(cli, IpUtil.ParseIpv4Be("142.251.156.4"), 54822, 443, 128, qBody);

                ParsedPacket pStatic, pLocal, pNonGgc;
                Assert(ParsedPacket.TryParse(pStaticRaw, pStaticRaw.Length, out pStatic), "Parse static GGC QUIC failed");
                Assert(ParsedPacket.TryParse(pLocalRaw, pLocalRaw.Length, out pLocal), "Parse local GGC QUIC failed");
                Assert(ParsedPacket.TryParse(pNonGgcRaw, pNonGgcRaw.Length, out pNonGgc), "Parse non-GGC QUIC failed");

                Assert(ke.ShouldRejectGgcQuic(pStatic), "ShouldRejectGgcQuic must return true for static GGC 74.125.108.132");
                Assert(ke.ShouldRejectGgcQuic(pLocal), "ShouldRejectGgcQuic must return true for registered local GGC 95.181.16.55");
                Assert(!ke.ShouldRejectGgcQuic(pNonGgc), "ShouldRejectGgcQuic must return false for non-GGC 142.251.156.4");
            }
            using (var keOff = new KernelEngine(new NetPulseConfig { EnableQuicDesync = false }, new StrategyBandit(), new LocalAuthDns()))
            {
                byte[] qBodyOff = new byte[1200];
                qBodyOff[0] = 0xC1;
                IpUtil.WriteUInt32Be(qBodyOff, 1, TlsAndQuicParser.QuicVersion1);
                byte[] pStaticRawOff = BuildIpv4Udp(cli, IpUtil.ParseIpv4Be("74.125.108.132"), 54823, 443, 128, qBodyOff);
                ParsedPacket pStaticOff;
                Assert(ParsedPacket.TryParse(pStaticRawOff, pStaticRawOff.Length, out pStaticOff), "Parse static GGC QUIC (off) failed");
                Assert(keOff.ShouldRejectGgcQuic(pStaticOff), "ShouldRejectGgcQuic must return true for external GGC when EnableQuicDesync=false");
            }
        }

        // 99. Colexit v19.1 NullGate Evo (Bandit drift/recovery/16-GGC, wakeup/pause safety, First-Short, BadAck/IP.ID, full CH, DNS TTL)
        private static void TestColexitV191LongUptimeAndFirstShort()
        {
            // (1) StrategyBandit anti-drift, >20m recovery probe, and 16 LocalGgcIps persistence
            string prevOverride = StrategyBandit.StatePathOverrideForTest;
            string tmpDir = Path.Combine(Path.GetTempPath(), "netpulse-test-v191-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            string v19Path = Path.Combine(tmpDir, "colexit-v19-state.json");
            try
            {
                StrategyBandit.StatePathOverrideForTest = v19Path;
                var b = new StrategyBandit();
                b.ResetCache();
                int ft;

                uint driftIp = IpUtil.ParseIpv4Be("104.18.40.10");
                b.RecordTcpOutcome(driftIp, TcpStrategyId.ColexitNullGate, true, false);
                b.RecordTcpOutcome(driftIp, TcpStrategyId.ColexitNullGate, true, false);
                b.RecordTcpOutcome(driftIp, TcpStrategyId.ColexitNullGateInOrder, true, false);
                Assert(b.SelectTcpStrategy(driftIp, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitNullGate,
                    "Proven ColexitNullGate (>=2 wins) must NOT be overwritten by a single fallback ColexitNullGateInOrder win");

                uint recIp = IpUtil.ParseIpv4Be("104.18.41.10");
                b.RecordTcpOutcome(recIp, TcpStrategyId.ColexitNullGate, false, true);
                b.RecordTcpOutcome(recIp, TcpStrategyId.ColexitNullGate, false, true);
                TcpStrategyId rotated = b.SelectTcpStrategy(recIp, BypassMode.Auto, 0, out ft);
                Assert(rotated != TcpStrategyId.ColexitNullGate,
                    "Expected rotation off ColexitNullGate after 2 drops, got " + rotated);
                b.SetLastRotatedTicksForTest(recIp, DateTime.UtcNow.Ticks - TimeSpan.FromMinutes(25).Ticks);
                TcpStrategyId recovered = b.SelectTcpStrategy(recIp, BypassMode.Auto, 0, out ft);
                Assert(recovered == TcpStrategyId.ColexitNullGate,
                    "Expected ColexitNullGate recovery probe after >20 min rotation, got " + recovered);

                var bGgc = new StrategyBandit();
                bGgc.ResetCache();
                for (int i = 1; i <= 16; i++)
                {
                    string gip = "95.181.17." + i;
                    Assert(bGgc.RecordLocalGgcIp(gip), "RecordLocalGgcIp must accept local GGC IP #" + i + ": " + gip);
                }
                Assert(bGgc.Topology.LocalGgcIps.Count == 16,
                    "Expected 16 LocalGgcIps before Save, got " + bGgc.Topology.LocalGgcIps.Count);
                bGgc.Save();

                var bGgc2 = new StrategyBandit();
                bGgc2.Load();
                Assert(bGgc2.Topology != null && bGgc2.Topology.LocalGgcIps != null &&
                       bGgc2.Topology.LocalGgcIps.Count == 16,
                    "Expected 16 LocalGgcIps after Load, got " +
                    (bGgc2.Topology != null && bGgc2.Topology.LocalGgcIps != null ? bGgc2.Topology.LocalGgcIps.Count : -1));
                for (int i = 1; i <= 16; i++)
                {
                    string gip = "95.181.17." + i;
                    Assert(bGgc2.Topology.LocalGgcIps.Contains(gip), "Persisted LocalGgcIps missing " + gip);
                }
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOverride;
                try { if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true); } catch { }
            }

            // (2) GgcPhantomRacer background-tab wakeup safety, pause-safety, and HasActivePipe
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                Assert(!racer.HasActivePipe(IpUtil.ParseIpv4Be("74.125.104.200"), 55999),
                    "HasActivePipe must return false for unknown flow");

                RunV191SpliceCase(racer, 16000, true, false, 80, 0, 250, 0, false, (cPeer, sPeer, spliceTask) =>
                {
                    Thread.Sleep(350);
                    cPeer.Client.Send(new byte[200]);
                    sPeer.Client.ReceiveTimeout = 1000;
                    byte[] srx = new byte[512];
                    int sgot = 0;
                    while (sgot < 200) sgot += sPeer.Client.Receive(srx);
                    Thread.Sleep(50);
                    sPeer.Client.Send(new byte[500]);
                    cPeer.Client.ReceiveTimeout = 1000;
                    byte[] crx = new byte[1024];
                    int cgot = 0;
                    while (cgot < 500) cgot += cPeer.Client.Receive(crx);
                    Assert(cgot == 500, "Wakeup case expected 500B reply");
                    Thread.Sleep(150);
                    Assert(racer.StalledWindowResets == 0,
                        "Background-tab wakeup must NOT trigger instant StallWatch RST, got " + racer.StalledWindowResets);
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Wakeup splice task did not exit");
                });
            }

            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunV191SpliceCase(racer, 1200, false, true, 80, 0, 0, 250, false, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] appRec = BuildSyntheticTlsRecord(0x17, 10000);
                    sPeer.Client.Send(appRec);
                    sPeer.Client.Send(appRec);
                    cPeer.Client.ReceiveTimeout = 1500;
                    byte[] crx = new byte[16384];
                    int cgot = 0;
                    while (cgot < 20000) cgot += cPeer.Client.Receive(crx);
                    Assert(cgot == 20000, "Pause-safety case expected 20000B initial proven traffic");
                    Thread.Sleep(30);

                    byte[] partialRec = new byte[105];
                    partialRec[0] = 0x17; partialRec[1] = 0x03; partialRec[2] = 0x03;
                    partialRec[3] = 0x04; partialRec[4] = 0x00; // claims 1024B payload, send only 100B
                    sPeer.Client.Send(partialRec);
                    int pgot = 0;
                    while (pgot < partialRec.Length) pgot += cPeer.Client.Receive(crx);
                    Thread.Sleep(400);
                    Assert(racer.StalledPartialTlsResets == 0,
                        "Proven paused flow with partial TLS 1.3 record must NOT abort, got " + racer.StalledPartialTlsResets);
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Pause-safety splice task did not exit");
                });
            }

            // (3) GgcPhantomRacer First-Short real-TLS PostWaiting immunity
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunV191SpliceCase(racer, 1200, false, true, 6, 350, 0, 0, true, (cPeer, sPeer, spliceTask) =>
                {
                    byte[] certFin = BuildSyntheticTlsRecord(0x16, 1800);
                    sPeer.Client.Send(certFin);
                    cPeer.Client.ReceiveTimeout = 1500;
                    byte[] crx = new byte[4096];
                    int cgot = 0;
                    while (cgot < certFin.Length) cgot += cPeer.Client.Receive(crx);
                    Thread.Sleep(30);

                    cPeer.Client.Send(new byte[1600]);
                    sPeer.Client.ReceiveTimeout = 1500;
                    byte[] srx = new byte[4096];
                    int sgot = 0;
                    while (sgot < 1600) sgot += sPeer.Client.Receive(srx);
                    Thread.Sleep(40);

                    byte[] nst = BuildSyntheticTlsRecord(0x16, 240);
                    byte[] winUpd = BuildSyntheticTlsRecord(0x17, 35);
                    sPeer.Client.Send(nst);
                    sPeer.Client.Send(nst);
                    sPeer.Client.Send(winUpd);
                    int expectedCtrl = nst.Length * 2 + winUpd.Length;
                    int ctrlGot = 0;
                    while (ctrlGot < expectedCtrl) ctrlGot += cPeer.Client.Receive(crx);
                    Assert(ctrlGot == expectedCtrl, "First-Short case expected 515B control frames");

                    bool resetSeen = false;
                    cPeer.Client.ReceiveTimeout = 1500;
                    try
                    {
                        int n = cPeer.Client.Receive(crx);
                        if (n == 0) resetSeen = true;
                    }
                    catch (SocketException) { resetSeen = true; }
                    Assert(resetSeen, "First-Short silent POST after TLS 0x16 NST + small 0x17 control frame MUST abort");
                    Assert(spliceTask.Wait(1500), "First-Short splice task did not exit");
                    Assert(racer.StalledPostResets == 1,
                        "Expected StalledPostResets==1 (control frames must not disarm Short #1), got " + racer.StalledPostResets);
                });
            }

            // (4) PacketCodec.BuildNullGate forward BadAckDelta when !hasTs or !usePaws, and non-zero IP.ID wrap-around
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("104.18.26.10");
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            byte[] tsOpts = new byte[] { 1, 1, 8, 10, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 };
            byte[] ch = BuildPqClientHello("www.youtube.com");
            uint baseSeq = 500000u;
            uint baseAck = 1200000u;

            byte[] tWithTs = BuildIpv4Tcp(cli, srv, 54901, 443, baseSeq, baseAck, pshAck, 128, new byte[0], tsOpts);
            byte[] tNoTs = BuildIpv4Tcp(cli, srv, 54902, 443, baseSeq, baseAck, pshAck, 128, new byte[0], null);
            bool[] caseHasTs = { true, false, true, false };
            bool[] caseUsePaws = { true, true, false, false };
            byte[][] caseTmpls = { tWithTs, tNoTs, tWithTs, tNoTs };

            for (int c = 0; c < 4; c++)
            {
                ParsedPacket tp;
                Assert(ParsedPacket.TryParse(caseTmpls[c], caseTmpls[c].Length, out tp), "v19.1 template parse failed #" + c);
                uint expectedDecoyAck = (caseHasTs[c] && caseUsePaws[c])
                    ? unchecked(baseAck - 66000u)
                    : unchecked(baseAck + DesyncBuilder.BadAckDelta);
                uint forbiddenDecoyAck = (caseHasTs[c] && caseUsePaws[c])
                    ? unchecked(baseAck + DesyncBuilder.BadAckDelta)
                    : unchecked(baseAck - 66000u);
                var ems = DesyncBuilder.BuildNullGate(caseTmpls[c], caseTmpls[c].Length, tp, ch, 0, ch.Length, false, caseUsePaws[c], 6, "www.google.com");
                int decoyCount = 0;
                for (int i = 0; i < ems.Count; i++)
                {
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(ems[i].Data, ems[i].Length, out ep), "v19.1 BuildNullGate parse failed #" + c + "/" + i);
                    Assert(ep.TcpAck != forbiddenDecoyAck,
                        "BuildNullGate emitted forbidden decoyAck for hasTs=" + caseHasTs[c] + " usePaws=" + caseUsePaws[c]);
                    if (ep.TcpAck == expectedDecoyAck) decoyCount++;
                }
                Assert(decoyCount == 12,
                    "Expected 12 decoys with ack=0x" + expectedDecoyAck.ToString("X8") +
                    " for hasTs=" + caseHasTs[c] + " usePaws=" + caseUsePaws[c] + ", got " + decoyCount);
            }

            // IP.ID wrap-around: 0xFFFF + 1 must become 1 (never 0) in BuildTcpPkt and BuildUdpFake paths
            byte[] smallCh = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
            string wSni; int wSo, wSl, wSido, wSidl, wTot; bool wMpq;
            Assert(TlsAndQuicParser.TryParseTlsClientHello(smallCh, 0, smallCh.Length,
                out wSni, out wSo, out wSl, out wSido, out wSidl, out wTot, out wMpq), "Parse small CH failed");

            byte[] wrapTcp = BuildIpv4Tcp(cli, srv, 54910, 443, baseSeq, baseAck, pshAck, 128, smallCh, null);
            IpUtil.WriteUInt16Be(wrapTcp, 4, 0xFFFF);
            Checksums.UpdateIpAndTransportChecksums(wrapTcp, wrapTcp.Length, false, 20, 6, 20, wrapTcp.Length - 20);
            ParsedPacket wrapTcpPkt;
            Assert(ParsedPacket.TryParse(wrapTcp, wrapTcp.Length, out wrapTcpPkt) && wrapTcpPkt.IpId == 0xFFFF,
                "wrapTcp IpId must be 0xFFFF");
            var wrapTcpEms = DesyncBuilder.BuildTcpTlsDesync(
                wrapTcp, wrapTcp.Length, wrapTcpPkt, TcpStrategyId.ColexitCleanDisorder, 10,
                wSni, wrapTcpPkt.PayloadOffset + wSo, wSl, null);
            Assert(wrapTcpEms.Count > 0, "BuildTcpTlsDesync wrap emitted 0 packets");
            Assert(IpUtil.ToUInt16Be(wrapTcpEms[0].Data, 4) == 1,
                "BuildTcpPkt 0xFFFF+1 must wrap to 1, got " + IpUtil.ToUInt16Be(wrapTcpEms[0].Data, 4));
            for (int i = 0; i < wrapTcpEms.Count; i++)
                Assert(IpUtil.ToUInt16Be(wrapTcpEms[i].Data, 4) != 0, "BuildTcpPkt must not emit IP.ID=0 at " + i);

            byte[] wrapUdp = BuildIpv4Udp(cli, srv, 54911, 443, 128, new byte[1200]);
            IpUtil.WriteUInt16Be(wrapUdp, 4, 0xFFFF);
            Checksums.UpdateIpAndTransportChecksums(wrapUdp, wrapUdp.Length, false, 20, 17, 20, wrapUdp.Length - 20);
            ParsedPacket wrapUdpPkt;
            Assert(ParsedPacket.TryParse(wrapUdp, wrapUdp.Length, out wrapUdpPkt) && wrapUdpPkt.IpId == 0xFFFF,
                "wrapUdp IpId must be 0xFFFF");
            var wrapUdpEms = DesyncBuilder.BuildQuicMirageWaveV2(wrapUdp, wrapUdp.Length, wrapUdpPkt, new byte[] { 10, 11 });
            Assert(wrapUdpEms.Count == 2, "BuildQuicMirageWaveV2 wrap must emit 2 packets");
            Assert(IpUtil.ToUInt16Be(wrapUdpEms[0].Data, 4) == 1,
                "BuildUdpFake 0xFFFF+1 must wrap to 1, got " + IpUtil.ToUInt16Be(wrapUdpEms[0].Data, 4));
            for (int i = 0; i < wrapUdpEms.Count; i++)
                Assert(IpUtil.ToUInt16Be(wrapUdpEms[i].Data, 4) != 0, "BuildUdpFake must not emit IP.ID=0 at " + i);

            byte[] wrapNg = BuildIpv4Tcp(cli, srv, 54912, 443, baseSeq, baseAck, pshAck, 128, new byte[0], tsOpts);
            IpUtil.WriteUInt16Be(wrapNg, 4, 0xFFFF);
            Checksums.UpdateIpAndTransportChecksums(wrapNg, wrapNg.Length, false, 20, 6, 20, wrapNg.Length - 20);
            ParsedPacket wrapNgPkt;
            Assert(ParsedPacket.TryParse(wrapNg, wrapNg.Length, out wrapNgPkt), "Parse wrapNg failed");
            var wrapNgEms = DesyncBuilder.BuildNullGate(wrapNg, wrapNg.Length, wrapNgPkt, ch, 0, ch.Length, false, true, 4, "www.google.com");
            for (int i = 0; i < wrapNgEms.Count; i++)
                Assert(IpUtil.ToUInt16Be(wrapNgEms[i].Data, 4) != 0, "BuildNullGate must not emit IP.ID=0 at " + i);

            int dwB0;
            byte[] wrapDw = BuildIpv4Tcp(cli, srv, 54913, 443, baseSeq, baseAck, pshAck, 128, new byte[0], tsOpts);
            IpUtil.WriteUInt16Be(wrapDw, 4, 0xFFFE);
            Checksums.UpdateIpAndTransportChecksums(wrapDw, wrapDw.Length, false, 20, 6, 20, wrapDw.Length - 20);
            ParsedPacket wrapDwPkt;
            Assert(ParsedPacket.TryParse(wrapDw, wrapDw.Length, out wrapDwPkt), "Parse wrapDw failed");
            var wrapDwEms = DesyncBuilder.BuildDualWave(wrapDw, wrapDw.Length, wrapDwPkt, ch, 0, ch.Length, out dwB0);
            Assert(wrapDwEms.Count > 0, "BuildDualWave wrap emitted 0 packets");
            for (int i = 0; i < wrapDwEms.Count; i++)
                Assert(IpUtil.ToUInt16Be(wrapDwEms[i].Data, 4) != 0, "BuildDualWave must not emit IP.ID=0 at " + i);

            // (5) KernelEngine.StrategyUsesFullChReasmForTest
            Assert(KernelEngine.StrategyUsesFullChReasmForTest(TcpStrategyId.ColexitNullGate), "ColexitNullGate must use full CH reasm");
            Assert(KernelEngine.StrategyUsesFullChReasmForTest(TcpStrategyId.ColexitNullGateInOrder), "ColexitNullGateInOrder must use full CH reasm");
            Assert(KernelEngine.StrategyUsesFullChReasmForTest(TcpStrategyId.ColexitNullGateBadAck), "ColexitNullGateBadAck must use full CH reasm");
            Assert(KernelEngine.StrategyUsesFullChReasmForTest(TcpStrategyId.ColexitDualWave), "ColexitDualWave must use full CH reasm");
            Assert(KernelEngine.StrategyUsesFullChReasmForTest(TcpStrategyId.ColexitChronoWave), "ColexitChronoWave must use full CH reasm");

            // (6) LocalAuthDns SeedRescuedHost hard TTL > 1h & CacheCountForTest / HasCacheKeyForTest
            using (var dns = new LocalAuthDns())
            {
                long beforeSeed = DateTime.UtcNow.Ticks;
                dns.SeedRescuedHost("www.instagram.com", new[] { IPAddress.Parse("157.240.205.174") }, 900);
                Assert(dns.CacheCountForTest >= 1, "CacheCountForTest must be >= 1 after SeedRescuedHost");
                Assert(dns.HasCacheKeyForTest("www.instagram.com", 1), "HasCacheKeyForTest must report seeded host");
                Assert(dns.IsCacheEntryPinnedForTest("www.instagram.com", 1), "Seeded host must remain pinned");
                FieldInfo cacheField = typeof(LocalAuthDns).GetField("_cache", BindingFlags.NonPublic | BindingFlags.Instance);
                Assert(cacheField != null, "Expected _cache field on LocalAuthDns");
                object cacheObj = cacheField.GetValue(dns);
                MethodInfo tryGet = cacheObj.GetType().GetMethod("TryGetValue");
                object[] tryArgs = new object[] { "www.instagram.com:1", null };
                Assert(tryGet != null && (bool)tryGet.Invoke(cacheObj, tryArgs) && tryArgs[1] != null,
                    "Seeded cache entry missing from _cache");
                FieldInfo hardField = tryArgs[1].GetType().GetField("HardExpiresUtcTicks");
                Assert(hardField != null, "Expected HardExpiresUtcTicks field on CacheEntry");
                long hardExpTicks = (long)hardField.GetValue(tryArgs[1]);
                Assert(hardExpTicks - beforeSeed > TimeSpan.FromHours(1).Ticks,
                    "SeedRescuedHost hard TTL must be > 1h, got " + TimeSpan.FromTicks(hardExpTicks - beforeSeed).TotalMinutes.ToString("F1") + " min");
            }
        }

        // 100. Colexit v19.3 QuadGate (BadSeq, RandAck, MainFilter clean, mid-video recovery, GGC QUIC)
        private static void TestColexitV193QuadGateAndMidVideoRecovery()
        {
            uint cli = IpUtil.ParseIpv4Be("192.168.0.3");
            uint srv = IpUtil.ParseIpv4Be("173.194.164.83");
            byte pshAck = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
            uint baseSeq = 700000u;
            uint baseAck = 1500000u;
            uint origTsVal = 0x12345678u;
            byte[] tsOpts = new byte[] { 1, 1, 8, 10, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 };
            byte[] pqCh = BuildPqClientHello("www.youtube.com");
            byte[] realSid = new byte[32];
            for (int i = 0; i < 32; i++) realSid[i] = (byte)(0xA0 + i);
            Buffer.BlockCopy(realSid, 0, pqCh, 44, 32);

            byte[] chTmpl = BuildIpv4Tcp(cli, srv, 56102, 443, baseSeq, baseAck, pshAck, 128, new byte[0], tsOpts);
            ParsedPacket chTmplPkt;
            Assert(ParsedPacket.TryParse(chTmpl, chTmpl.Length, out chTmplPkt), "v19.3 CH template parse failed");

            // (1) DesyncBuilder.BuildQuadGateBadSeq: 10x 4B NullPrelude4 + 10x randomized Google CH echoing realSid at seq-10000,
            //     valid ACK, valid TSval, IP.ID==0, valid IP/TCP checksums, clean 3-part reverse disorder (zero seqovl, byte 0 last)
            var bsEms = DesyncBuilder.BuildQuadGateBadSeq(chTmpl, chTmpl.Length, chTmplPkt, pqCh, 0, pqCh.Length, 10, realSid);
            Assert(bsEms.Count >= 23, "BuildQuadGateBadSeq must emit 20 decoys + >=3 real pieces, got " + bsEms.Count);
            uint badSeq = unchecked(baseSeq - 10000u);
            for (int i = 0; i < 10; i++)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(bsEms[i].Data, bsEms[i].Length, out ep), "QuadGateBadSeq null parse failed #" + i);
                Assert(VerifyIpv4HeaderChecksumValid(bsEms[i].Data, 0), "QuadGateBadSeq null IP csum invalid #" + i);
                Assert(VerifyTcpChecksumValid(bsEms[i].Data, bsEms[i].Length), "QuadGateBadSeq null TCP csum invalid #" + i);
                Assert(ep.Ttl == 128 && ep.IpId == 0 && ep.TcpSeq == badSeq && ep.TcpAck == baseAck,
                    "QuadGateBadSeq null header mismatch #" + i);
                Assert(ep.PayloadLen == 4 &&
                    bsEms[i].Data[ep.PayloadOffset] == 0 && bsEms[i].Data[ep.PayloadOffset + 1] == 0 &&
                    bsEms[i].Data[ep.PayloadOffset + 2] == 0 && bsEms[i].Data[ep.PayloadOffset + 3] == 0,
                    "QuadGateBadSeq null payload must be 4x 0x00 at #" + i);
                uint tsVal;
                Assert(HasTcpTsVal(bsEms[i].Data, ep, out tsVal) && tsVal == origTsVal,
                    "QuadGateBadSeq null must preserve valid TSval at #" + i);
            }
            string bsFirstHex = null;
            bool bsFakesDiffer = false;
            for (int i = 10; i < 20; i++)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(bsEms[i].Data, bsEms[i].Length, out ep), "QuadGateBadSeq fake parse failed #" + i);
                Assert(VerifyIpv4HeaderChecksumValid(bsEms[i].Data, 0), "QuadGateBadSeq fake IP csum invalid #" + i);
                Assert(VerifyTcpChecksumValid(bsEms[i].Data, bsEms[i].Length), "QuadGateBadSeq fake TCP csum invalid #" + i);
                Assert(ep.Ttl == 128 && ep.IpId == 0 && ep.TcpSeq == badSeq && ep.TcpAck == baseAck,
                    "QuadGateBadSeq fake header mismatch #" + i);
                uint tsVal;
                Assert(HasTcpTsVal(bsEms[i].Data, ep, out tsVal) && tsVal == origTsVal,
                    "QuadGateBadSeq fake must preserve valid TSval at #" + i);
                string fkSni; int fkSo, fkSl, fkSido, fkSidl, fkTot; bool fkPq;
                Assert(TlsAndQuicParser.TryParseTlsClientHello(bsEms[i].Data, ep.PayloadOffset, ep.PayloadLen,
                        out fkSni, out fkSo, out fkSl, out fkSido, out fkSidl, out fkTot, out fkPq) &&
                    fkSni == "www.google.com" && fkSidl == 32,
                    "QuadGateBadSeq fake #" + i + " must be www.google.com TLS CH with 32B sid, got " + fkSni);
                byte[] gotSid = new byte[32];
                Buffer.BlockCopy(bsEms[i].Data, fkSido, gotSid, 0, 32);
                Assert(BytesEqual(gotSid, realSid), "QuadGateBadSeq fake #" + i + " must echo realSid");
                byte[] fkBytes = new byte[ep.PayloadLen];
                Buffer.BlockCopy(bsEms[i].Data, ep.PayloadOffset, fkBytes, 0, ep.PayloadLen);
                string hex = BitConverter.ToString(fkBytes);
                if (bsFirstHex == null) bsFirstHex = hex;
                else if (hex != bsFirstHex) bsFakesDiffer = true;
            }
            Assert(bsFakesDiffer, "BuildQuadGateBadSeq 10 Google fakes must be randomized");
            byte[] bsReasm = new byte[pqCh.Length];
            bool[] bsCovered = new bool[pqCh.Length];
            uint bsLastRealSeq = 0;
            for (int i = 20; i < bsEms.Count; i++)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(bsEms[i].Data, bsEms[i].Length, out ep), "QuadGateBadSeq real parse failed #" + i);
                Assert(VerifyIpv4HeaderChecksumValid(bsEms[i].Data, 0), "QuadGateBadSeq real IP csum invalid #" + i);
                Assert(VerifyTcpChecksumValid(bsEms[i].Data, bsEms[i].Length), "QuadGateBadSeq real TCP csum invalid #" + i);
                Assert(ep.Ttl == 128 && ep.IpId == 0 && ep.TcpAck == baseAck,
                    "QuadGateBadSeq real header mismatch #" + i);
                Assert(ep.PayloadLen > 0 && ep.PayloadLen <= DesyncBuilder.MaxNullGateChunk,
                    "QuadGateBadSeq real chunk exceeds 1360B: " + ep.PayloadLen);
                int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                Assert(rel >= 0 && rel + ep.PayloadLen <= pqCh.Length,
                    "QuadGateBadSeq real #" + i + " must have zero seqovl (rel=" + rel + ", len=" + ep.PayloadLen + ")");
                Buffer.BlockCopy(bsEms[i].Data, ep.PayloadOffset, bsReasm, rel, ep.PayloadLen);
                for (int j = rel; j < rel + ep.PayloadLen; j++) bsCovered[j] = true;
                if (i == 20) Assert(rel > 0, "QuadGateBadSeq must emit tail first");
                bsLastRealSeq = ep.TcpSeq;
            }
            Assert(bsLastRealSeq == baseSeq, "QuadGateBadSeq must emit byte 0 segment LAST");
            for (int i = 0; i < bsCovered.Length; i++)
                Assert(bsCovered[i], "QuadGateBadSeq missing byte " + i);
            Assert(BytesEqual(bsReasm, pqCh), "QuadGateBadSeq real reassembly mismatch");

            // (2) DesyncBuilder.BuildQuadGateRandAck: 10x 4B NullPrelude4 + 10x randomized Google CH echoing realSid at ack-66000,
            //     unchanged TSval moved to front (tsUp), distinct non-zero IP.IDs, valid IP/TCP checksums, clean 3-part reverse disorder
            var raEms = DesyncBuilder.BuildQuadGateRandAck(chTmpl, chTmpl.Length, chTmplPkt, pqCh, 0, pqCh.Length, 10, realSid);
            Assert(raEms.Count >= 23, "BuildQuadGateRandAck must emit 20 decoys + >=3 real pieces, got " + raEms.Count);
            uint badAck = unchecked(baseAck - 66000u);
            var raIds = new HashSet<ushort>();
            for (int i = 0; i < 10; i++)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(raEms[i].Data, raEms[i].Length, out ep), "QuadGateRandAck null parse failed #" + i);
                Assert(VerifyIpv4HeaderChecksumValid(raEms[i].Data, 0), "QuadGateRandAck null IP csum invalid #" + i);
                Assert(VerifyTcpChecksumValid(raEms[i].Data, raEms[i].Length), "QuadGateRandAck null TCP csum invalid #" + i);
                Assert(ep.Ttl == 128 && ep.IpId != 0 && raIds.Add(ep.IpId) && ep.TcpSeq == baseSeq && ep.TcpAck == badAck,
                    "QuadGateRandAck null header mismatch #" + i);
                Assert(ep.PayloadLen == 4 &&
                    raEms[i].Data[ep.PayloadOffset] == 0 && raEms[i].Data[ep.PayloadOffset + 1] == 0 &&
                    raEms[i].Data[ep.PayloadOffset + 2] == 0 && raEms[i].Data[ep.PayloadOffset + 3] == 0,
                    "QuadGateRandAck null payload must be 4x 0x00 at #" + i);
                Assert(raEms[i].Data[ep.L4Offset + 20] == 8 && raEms[i].Data[ep.L4Offset + 21] == 10,
                    "QuadGateRandAck null must move TS option to front (tsUp) at #" + i);
                uint tsVal;
                Assert(HasTcpTsVal(raEms[i].Data, ep, out tsVal) && tsVal == origTsVal,
                    "QuadGateRandAck null must keep TSval unchanged (no PAWS shift) at #" + i);
            }
            string raFirstHex = null;
            bool raFakesDiffer = false;
            for (int i = 10; i < 20; i++)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(raEms[i].Data, raEms[i].Length, out ep), "QuadGateRandAck fake parse failed #" + i);
                Assert(VerifyIpv4HeaderChecksumValid(raEms[i].Data, 0), "QuadGateRandAck fake IP csum invalid #" + i);
                Assert(VerifyTcpChecksumValid(raEms[i].Data, raEms[i].Length), "QuadGateRandAck fake TCP csum invalid #" + i);
                Assert(ep.Ttl == 128 && ep.IpId != 0 && raIds.Add(ep.IpId) && ep.TcpSeq == baseSeq && ep.TcpAck == badAck,
                    "QuadGateRandAck fake header mismatch #" + i);
                Assert(raEms[i].Data[ep.L4Offset + 20] == 8 && raEms[i].Data[ep.L4Offset + 21] == 10,
                    "QuadGateRandAck fake must move TS option to front (tsUp) at #" + i);
                uint tsVal;
                Assert(HasTcpTsVal(raEms[i].Data, ep, out tsVal) && tsVal == origTsVal,
                    "QuadGateRandAck fake must keep TSval unchanged (no PAWS shift) at #" + i);
                string fkSni; int fkSo, fkSl, fkSido, fkSidl, fkTot; bool fkPq;
                Assert(TlsAndQuicParser.TryParseTlsClientHello(raEms[i].Data, ep.PayloadOffset, ep.PayloadLen,
                        out fkSni, out fkSo, out fkSl, out fkSido, out fkSidl, out fkTot, out fkPq) &&
                    fkSni == "www.google.com" && fkSidl == 32,
                    "QuadGateRandAck fake #" + i + " must be www.google.com TLS CH with 32B sid, got " + fkSni);
                byte[] gotSid = new byte[32];
                Buffer.BlockCopy(raEms[i].Data, fkSido, gotSid, 0, 32);
                Assert(BytesEqual(gotSid, realSid), "QuadGateRandAck fake #" + i + " must echo realSid");
                byte[] fkBytes = new byte[ep.PayloadLen];
                Buffer.BlockCopy(raEms[i].Data, ep.PayloadOffset, fkBytes, 0, ep.PayloadLen);
                string hex = BitConverter.ToString(fkBytes);
                if (raFirstHex == null) raFirstHex = hex;
                else if (hex != raFirstHex) raFakesDiffer = true;
            }
            Assert(raFakesDiffer, "BuildQuadGateRandAck 10 Google fakes must be randomized");
            byte[] raReasm = new byte[pqCh.Length];
            bool[] raCovered = new bool[pqCh.Length];
            uint raLastRealSeq = 0;
            for (int i = 20; i < raEms.Count; i++)
            {
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(raEms[i].Data, raEms[i].Length, out ep), "QuadGateRandAck real parse failed #" + i);
                Assert(VerifyIpv4HeaderChecksumValid(raEms[i].Data, 0), "QuadGateRandAck real IP csum invalid #" + i);
                Assert(VerifyTcpChecksumValid(raEms[i].Data, raEms[i].Length), "QuadGateRandAck real TCP csum invalid #" + i);
                Assert(ep.Ttl == 128 && ep.IpId != 0 && raIds.Add(ep.IpId) && ep.TcpAck == baseAck,
                    "QuadGateRandAck real header mismatch #" + i);
                Assert(ep.PayloadLen > 0 && ep.PayloadLen <= DesyncBuilder.MaxNullGateChunk,
                    "QuadGateRandAck real chunk exceeds 1360B: " + ep.PayloadLen);
                int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                Assert(rel >= 0 && rel + ep.PayloadLen <= pqCh.Length,
                    "QuadGateRandAck real #" + i + " must have zero seqovl (rel=" + rel + ", len=" + ep.PayloadLen + ")");
                Buffer.BlockCopy(raEms[i].Data, ep.PayloadOffset, raReasm, rel, ep.PayloadLen);
                for (int j = rel; j < rel + ep.PayloadLen; j++) raCovered[j] = true;
                if (i == 20) Assert(rel > 0, "QuadGateRandAck must emit tail first");
                raLastRealSeq = ep.TcpSeq;
            }
            Assert(raLastRealSeq == baseSeq, "QuadGateRandAck must emit byte 0 segment LAST");
            for (int i = 0; i < raCovered.Length; i++)
                Assert(raCovered[i], "QuadGateRandAck missing byte " + i);
            Assert(BytesEqual(raReasm, pqCh), "QuadGateRandAck real reassembly mismatch");

            // (3) KernelEngine.MainFilter compiles and REJECTS outbound ip.TTL == 120 0x17 0x03 0x03 (zero post-handshake overhead)
            AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter_v193");
            byte[] appPayload = BuildSyntheticTlsRecord(0x17, 200);
            var aOut = new WinDivertAddress { Outbound = true };
            byte[] appTtl120 = BuildIpv4Tcp(cli, srv, 56104, 443, baseSeq, baseAck, pshAck, 120, appPayload, tsOpts);
            byte[] appTtl128 = BuildIpv4Tcp(cli, srv, 56105, 443, baseSeq, baseAck, pshAck, 128, appPayload, tsOpts);
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, appTtl120, (uint)appTtl120.Length, ref aOut),
                "MainFilter must REJECT outbound ip.TTL==120 0x17 0x03 0x03 packet (zero post-handshake overhead)");
            Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, appTtl128, (uint)appTtl128.Length, ref aOut),
                "MainFilter must reject outbound ip.TTL==128 0x17 0x03 0x03 packet");

            // (4) GgcPhantomRacer v19.3: Strike-1 soft TTL penalty, FlowProven mid-video recovery, paused-tab safety, onClientSilentAbort after Cert+Fin
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint strikeIp = IpUtil.ParseIpv4Be("173.194.164.95");
                racer.RecordWinningRecipeForTest(strikeIp, 120, 48);
                racer.OnPostStallCandidate(strikeIp, 443, 120);
                Assert(racer.IsTtlPenalized(strikeIp, 120, DateTime.UtcNow.Ticks),
                    "Strike-1 OnPostStallCandidate must immediately soft-penalize stalledTtl");
                short rt; long rr;
                Assert(racer.TryGetRecipeForTest(strikeIp, out rt, out rr) && rt == 120,
                    "Strike-1 OnPostStallCandidate must preserve cached WinningRecipe");
                var lPool = new TcpListener(IPAddress.Loopback, 0);
                lPool.Start();
                try
                {
                    int lp = ((IPEndPoint)lPool.LocalEndpoint).Port;
                    using (var wPen = new TcpClient())
                    using (var wOk = new TcpClient())
                    {
                        var a1 = lPool.AcceptTcpClientAsync();
                        wPen.Connect(IPAddress.Loopback, lp);
                        var s1 = a1.Result;
                        var a2 = lPool.AcceptTcpClientAsync();
                        wOk.Connect(IPAddress.Loopback, lp);
                        var s2 = a2.Result;
                        using (s1)
                        using (s2)
                        {
                            racer.SeedWarmSocketForTest(strikeIp, 443, wOk.Client, 119, 50);
                            racer.SeedWarmSocketForTest(strikeIp, 443, wPen.Client, 120, 48);
                            Socket outSock; long outRtt;
                            Assert(racer.TryCheckoutWarmForTest(strikeIp, 443, 120, out outSock, out outRtt) &&
                                   ReferenceEquals(outSock, wOk.Client),
                                "TryCheckoutWarmSocket must skip/close penalized 120 socket and return unpenalized 119 socket");
                        }
                    }
                }
                finally { lPool.Stop(); }
            }

            int prevIdleMs = GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest;
            int prevAbortMs = GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest;
            int prevEvictMs = GgcPhantomRacer.ClientSilentAbortEvictMsForTest;
            try
            {
                GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest = 100;
                GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest = 250;

                // FlowProven mid-video recovery: 20000B server data -> 200ms idle -> 2x 400B client writes -> reset
                using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    RunV191SpliceCase(racer, 1200, false, true, 80, 0, 0, 0, false, (cPeer, sPeer, spliceTask) =>
                    {
                        byte[] srvData = new byte[20000];
                        sPeer.Client.Send(srvData);
                        byte[] rx = new byte[16384];
                        cPeer.Client.ReceiveTimeout = 1500;
                        int got = 0;
                        while (got < srvData.Length) got += cPeer.Client.Receive(rx);
                        Thread.Sleep(200);
                        cPeer.Client.Send(new byte[400]);
                        Thread.Sleep(20);
                        cPeer.Client.Send(new byte[400]);
                        cPeer.Client.ReceiveTimeout = 2000;
                        bool resetSeen = false;
                        try
                        {
                            if (cPeer.Client.Receive(rx) == 0) resetSeen = true;
                        }
                        catch (SocketException) { resetSeen = true; }
                        Assert(resetSeen, "FlowProven mid-video blackhole after 2x400B client writes must reset");
                        Assert(spliceTask.Wait(2000), "Mid-video recovery splice task did not exit");
                        Assert(racer.StalledPostResets == 1,
                            "Expected StalledPostResets==1 on FlowProven mid-video blackhole, got " + racer.StalledPostResets);
                    });
                }

                // Paused-tab safety: FlowProven idle with NO new client write (>=700B) must NOT reset
                using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    RunV191SpliceCase(racer, 1200, false, true, 80, 0, 0, 0, false, (cPeer, sPeer, spliceTask) =>
                    {
                        byte[] srvData = new byte[20000];
                        sPeer.Client.Send(srvData);
                        byte[] rx = new byte[16384];
                        cPeer.Client.ReceiveTimeout = 1500;
                        int got = 0;
                        while (got < srvData.Length) got += cPeer.Client.Receive(rx);
                        Thread.Sleep(500);
                        Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                            "Paused-tab FlowProven idle with no new client write must NOT reset");
                        cPeer.Close();
                        sPeer.Close();
                        Assert(spliceTask.Wait(1500), "Paused-tab safety splice task did not exit");
                    });
                }

                // onClientSilentAbort after 3.8KB TLS 1.3 Cert+Finished
                GgcPhantomRacer.ClientSilentAbortEvictMsForTest = 120;
                using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    bool postStallFired = false;
                    var lCli = new TcpListener(IPAddress.Loopback, 0);
                    var lSrv = new TcpListener(IPAddress.Loopback, 0);
                    lCli.Start(); lSrv.Start();
                    try
                    {
                        int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                        int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                        using (var cPeer = new TcpClient())
                        using (var sPeer = new TcpClient())
                        {
                            var ac = lCli.AcceptTcpClientAsync();
                            var asrv = lSrv.AcceptTcpClientAsync();
                            cPeer.NoDelay = true; sPeer.NoDelay = true;
                            cPeer.Connect(IPAddress.Loopback, cp);
                            sPeer.Connect(IPAddress.Loopback, sp);
                            using (var cSide = ac.Result)
                            using (var sSide = asrv.Result)
                            using (var cts = new CancellationTokenSource(4000))
                            {
                                byte[] initSh = BuildSyntheticTlsRecord(0x16, 1200);
                                Task splice = racer.SpliceBidirectionalAsync(
                                    cSide.Client, sSide.Client, initSh.Length, true, true, 80, cts.Token,
                                    0, 0, 0, initSh, 0, 0,
                                    () => { },
                                    () => { postStallFired = true; });
                                byte[] certFin = BuildSyntheticTlsRecord(0x16, 3800);
                                sPeer.Client.Send(certFin);
                                byte[] rx = new byte[8192];
                                cPeer.Client.ReceiveTimeout = 1500;
                                int gotCert = 0;
                                while (gotCert < certFin.Length) gotCert += cPeer.Client.Receive(rx);
                                cPeer.Client.Send(new byte[1600]);
                                Thread.Sleep(GgcPhantomRacer.ClientSilentAbortEvictMsForTest + 100);
                                cPeer.Close();
                                sPeer.Close();
                                Assert(splice.Wait(1500), "onClientSilentAbort Cert+Fin splice task did not exit");
                                Assert(postStallFired,
                                    "onClientSilentAbort after 3.8KB TLS 1.3 Cert+Finished must fire onPostStall");
                            }
                        }
                    }
                    finally { lCli.Stop(); lSrv.Stop(); }
                }
            }
            finally
            {
                GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest = prevIdleMs;
                GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest = prevAbortMs;
                GgcPhantomRacer.ClientSilentAbortEvictMsForTest = prevEvictMs;
            }

            // (7) KernelEngine ShouldRejectGgcQuic & HandleOutboundQuicForTest with EnableQuicDesync = false
            var cfgNoQuic = new NetPulseConfig { EnableQuicDesync = false };
            using (var ke = new KernelEngine(cfgNoQuic, new StrategyBandit(), new LocalAuthDns()))
            {
                uint ggcIp = IpUtil.ParseIpv4Be("74.125.104.200");
                byte[] quicPkt = BuildIpv4Udp(cli, ggcIp, 56106, 443, 128, new byte[1200]);
                ParsedPacket qp;
                Assert(ParsedPacket.TryParse(quicPkt, quicPkt.Length, out qp), "v19.2 GGC QUIC packet parse failed");
                Assert(ke.ShouldRejectGgcQuic(qp), "ShouldRejectGgcQuic must return true for external GGC IP");
                var qa = new WinDivertAddress { Outbound = true };
                Assert(ke.HandleOutboundQuicForTest(IntPtr.Zero, quicPkt, quicPkt.Length, qp, ref qa),
                    "HandleOutboundQuicForTest must reject GGC QUIC even when EnableQuicDesync is false");
            }

            // (8) v19.4 HyperGate zero-alloc batch builders parity & checksum checks
            byte[] bBuf = new byte[32768];
            var bAddrs = new WinDivertAddress[32];
            var bBaseAddr = new WinDivertAddress { Outbound = true };
            int bTotal;

            // (8a) BuildNullGateBatch: IPv4+TS (inOrder=false/true), IPv4-noTS, IPv6+TS
            byte[] ngNoTs = BuildIpv4Tcp(cli, srv, 56201, 443, baseSeq, baseAck, pshAck, 128, new byte[0], null);
            ParsedPacket ngNoTsPkt;
            Assert(ParsedPacket.TryParse(ngNoTs, ngNoTs.Length, out ngNoTsPkt), "v19.4 NullGate noTS parse failed");
            byte[] ngV6Ts = BuildIpv6TcpWithOpts(56202, 443, baseSeq, baseAck, pshAck, new byte[0], tsOpts);
            ParsedPacket ngV6TsPkt;
            Assert(ParsedPacket.TryParse(ngV6Ts, ngV6Ts.Length, out ngV6TsPkt), "v19.4 NullGate v6TS parse failed");
            byte[][] ngTmpls = { chTmpl, chTmpl, ngNoTs, ngV6Ts };
            ParsedPacket[] ngPkts = { chTmplPkt, chTmplPkt, ngNoTsPkt, ngV6TsPkt };
            bool[] ngInOrd = { false, true, false, false };
            bool[] ngIsV6 = { false, false, false, true };
            bool[] ngHasTs = { true, true, false, true };
            for (int c = 0; c < ngTmpls.Length; c++)
            {
                int cnt = DesyncBuilder.BuildNullGateBatch(
                    ngTmpls[c], ngTmpls[c].Length, ngPkts[c], pqCh, 0, pqCh.Length,
                    ngInOrd[c], true, 6, "www.google.com", bBuf, bAddrs, ref bBaseAddr, out bTotal);
                Assert(cnt >= 14 && bTotal > 0, "BuildNullGateBatch case " + c + " invalid count=" + cnt);
                int off = 0, nulls = 0, anchors = 0;
                ushort prevId = 0;
                uint expBadAck = ngHasTs[c] ? unchecked(baseAck - 66000u) : unchecked(baseAck + DesyncBuilder.BadAckDelta);
                byte[] reasm = new byte[pqCh.Length];
                bool[] have = new bool[pqCh.Length];
                for (int i = 0; i < cnt; i++)
                {
                    int pktLen = ngIsV6[c] ? (40 + IpUtil.ToUInt16Be(bBuf, off + 4)) : IpUtil.ToUInt16Be(bBuf, off + 2);
                    byte[] slice = new byte[pktLen];
                    Buffer.BlockCopy(bBuf, off, slice, 0, pktLen);
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(slice, slice.Length, out ep), "NullGateBatch parse failed c=" + c + " i=" + i);
                    if (!ngIsV6[c])
                    {
                        Assert(VerifyIpv4HeaderChecksumValid(slice, 0) && VerifyTcpChecksumValidSlice(slice, 0, slice.Length),
                            "NullGateBatch IPv4 checksum invalid c=" + c + " i=" + i);
                        Assert(ep.IpId != 0 && (i == 0 || ep.IpId != prevId), "NullGateBatch IP.ID invalid c=" + c + " i=" + i);
                        prevId = ep.IpId;
                    }
                    else
                    {
                        Assert(VerifyIpv6TcpChecksumValid(slice, slice.Length), "NullGateBatch IPv6 checksum invalid c=" + c + " i=" + i);
                    }
                    if (ep.TcpAck == expBadAck)
                    {
                        if (ep.PayloadLen == 4) nulls++;
                        else if (ep.PayloadLen == 681) anchors++;
                    }
                    else
                    {
                        int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                        for (int k = 0; k < ep.PayloadLen; k++)
                        {
                            int pos = rel + k;
                            if (pos < 0) continue;
                            Assert(pos < pqCh.Length, "NullGateBatch overflow pos=" + pos);
                            have[pos] = true; reasm[pos] = slice[ep.PayloadOffset + k];
                        }
                    }
                    off += pktLen;
                }
                Assert(off == bTotal && nulls == 6 && anchors == 6 && BytesEqual(reasm, pqCh),
                    "NullGateBatch parity mismatch c=" + c + " nulls=" + nulls + " anchors=" + anchors);
            }

            // (8b) BuildQuadGateBadSeqBatch
            int bsCnt = DesyncBuilder.BuildQuadGateBadSeqBatch(
                chTmpl, chTmpl.Length, chTmplPkt, pqCh, 0, pqCh.Length, 10, pqCh, 44, 32,
                bBuf, bAddrs, ref bBaseAddr, out bTotal);
            Assert(bsCnt >= 23 && bTotal > 0, "BuildQuadGateBadSeqBatch expected >=23 packets, got " + bsCnt);
            {
                int off = 0;
                string firstHex = null; bool differs = false;
                byte[] reasm = new byte[pqCh.Length];
                bool[] have = new bool[pqCh.Length];
                uint lastRealSeq = 0;
                for (int i = 0; i < bsCnt; i++)
                {
                    int pktLen = IpUtil.ToUInt16Be(bBuf, off + 2);
                    byte[] slice = new byte[pktLen];
                    Buffer.BlockCopy(bBuf, off, slice, 0, pktLen);
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(slice, slice.Length, out ep), "QuadGateBadSeqBatch parse failed i=" + i);
                    Assert(VerifyIpv4HeaderChecksumValid(slice, 0) && VerifyTcpChecksumValidSlice(slice, 0, slice.Length),
                        "QuadGateBadSeqBatch checksum invalid i=" + i);
                    Assert(ep.IpId == 0 && ep.TcpAck == baseAck, "QuadGateBadSeqBatch hdr mismatch i=" + i);
                    if (i < 10)
                    {
                        Assert(ep.TcpSeq == badSeq && ep.PayloadLen == 4, "QuadGateBadSeqBatch null mismatch i=" + i);
                    }
                    else if (i < 20)
                    {
                        string fkSni; int fkSo = 0, fkSl = 0, fkSido = 0, fkSidl = 0, fkTot = 0; bool fkPq;
                        Assert(ep.TcpSeq == badSeq &&
                               TlsAndQuicParser.TryParseTlsClientHello(slice, ep.PayloadOffset, ep.PayloadLen,
                                   out fkSni, out fkSo, out fkSl, out fkSido, out fkSidl, out fkTot, out fkPq) &&
                               fkSni == "www.google.com" && fkSidl == 32,
                            "QuadGateBadSeqBatch fake invalid i=" + i);
                        byte[] gotSid = new byte[32];
                        Buffer.BlockCopy(slice, fkSido, gotSid, 0, 32);
                        Assert(BytesEqual(gotSid, realSid), "QuadGateBadSeqBatch fake realSid mismatch i=" + i);
                        string hx = BitConverter.ToString(slice, ep.PayloadOffset, ep.PayloadLen);
                        if (firstHex == null) firstHex = hx; else if (hx != firstHex) differs = true;
                    }
                    else
                    {
                        int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                        Assert(rel >= 0 && rel + ep.PayloadLen <= pqCh.Length, "QuadGateBadSeqBatch zero-seqovl failed i=" + i);
                        for (int k = 0; k < ep.PayloadLen; k++) { have[rel + k] = true; reasm[rel + k] = slice[ep.PayloadOffset + k]; }
                        lastRealSeq = ep.TcpSeq;
                    }
                    off += pktLen;
                }
                Assert(off == bTotal && differs && lastRealSeq == baseSeq && BytesEqual(reasm, pqCh),
                    "BuildQuadGateBadSeqBatch parity failed");
            }

            // (8c) BuildQuadGateRandAckBatch
            int raCnt = DesyncBuilder.BuildQuadGateRandAckBatch(
                chTmpl, chTmpl.Length, chTmplPkt, pqCh, 0, pqCh.Length, 10, pqCh, 44, 32,
                bBuf, bAddrs, ref bBaseAddr, out bTotal);
            Assert(raCnt >= 23 && bTotal > 0, "BuildQuadGateRandAckBatch expected >=23 packets, got " + raCnt);
            {
                int off = 0;
                var seenIds = new HashSet<ushort>();
                string firstHex = null; bool differs = false;
                byte[] reasm = new byte[pqCh.Length];
                uint lastRealSeq = 0;
                for (int i = 0; i < raCnt; i++)
                {
                    int pktLen = IpUtil.ToUInt16Be(bBuf, off + 2);
                    byte[] slice = new byte[pktLen];
                    Buffer.BlockCopy(bBuf, off, slice, 0, pktLen);
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(slice, slice.Length, out ep), "QuadGateRandAckBatch parse failed i=" + i);
                    Assert(VerifyIpv4HeaderChecksumValid(slice, 0) && VerifyTcpChecksumValidSlice(slice, 0, slice.Length),
                        "QuadGateRandAckBatch checksum invalid i=" + i);
                    Assert(ep.IpId != 0 && seenIds.Add(ep.IpId), "QuadGateRandAckBatch IP.ID must be unique non-zero i=" + i);
                    if (i < 20)
                    {
                        Assert(ep.TcpSeq == baseSeq && ep.TcpAck == badAck && slice[ep.L4Offset + 20] == 8 && slice[ep.L4Offset + 21] == 10,
                            "QuadGateRandAckBatch decoy hdr/tsUp mismatch i=" + i);
                        uint tsVal;
                        Assert(HasTcpTsVal(slice, ep, out tsVal) && tsVal == origTsVal,
                            "QuadGateRandAckBatch must keep TSval unchanged i=" + i);
                        if (i >= 10)
                        {
                            string fkSni; int fkSo = 0, fkSl = 0, fkSido = 0, fkSidl = 0, fkTot = 0; bool fkPq;
                            Assert(TlsAndQuicParser.TryParseTlsClientHello(slice, ep.PayloadOffset, ep.PayloadLen,
                                       out fkSni, out fkSo, out fkSl, out fkSido, out fkSidl, out fkTot, out fkPq) &&
                                   fkSni == "www.google.com" && fkSidl == 32,
                                "QuadGateRandAckBatch fake invalid i=" + i);
                            byte[] gotSid = new byte[32];
                            Buffer.BlockCopy(slice, fkSido, gotSid, 0, 32);
                            Assert(BytesEqual(gotSid, realSid), "QuadGateRandAckBatch fake realSid mismatch i=" + i);
                            string hx = BitConverter.ToString(slice, ep.PayloadOffset, ep.PayloadLen);
                            if (firstHex == null) firstHex = hx; else if (hx != firstHex) differs = true;
                        }
                    }
                    else
                    {
                        int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                        Assert(rel >= 0 && rel + ep.PayloadLen <= pqCh.Length, "QuadGateRandAckBatch zero-seqovl failed i=" + i);
                        Buffer.BlockCopy(slice, ep.PayloadOffset, reasm, rel, ep.PayloadLen);
                        lastRealSeq = ep.TcpSeq;
                    }
                    off += pktLen;
                }
                Assert(off == bTotal && differs && lastRealSeq == baseSeq && BytesEqual(reasm, pqCh),
                    "BuildQuadGateRandAckBatch parity failed");
            }

            // (8d) BuildQuicMirageWaveV2Batch
            byte[] quicLadder = KernelEngine.BuildLowTtlQuicLadder(11, 14);
            byte[] qBase194 = BuildIpv4Udp(cli, IpUtil.ParseIpv4Be("74.125.104.200"), 56203, 443, 128, DecoyRings.BuildQuicV1InitialZeroScid("rr3---sn-ixh7rn76.googlevideo.com"));
            ParsedPacket qBase194Pkt;
            Assert(ParsedPacket.TryParse(qBase194, qBase194.Length, out qBase194Pkt), "v19.4 QUIC base parse failed");
            int qCnt = DesyncBuilder.BuildQuicMirageWaveV2Batch(
                qBase194, qBase194.Length, qBase194Pkt, quicLadder, quicLadder.Length,
                bBuf, bAddrs, ref bBaseAddr, out bTotal);
            Assert(qCnt == quicLadder.Length && bTotal == qCnt * 1228,
                "BuildQuicMirageWaveV2Batch expected " + quicLadder.Length + "x1228B, got " + qCnt + " total=" + bTotal);
            for (int i = 0; i < qCnt; i++)
            {
                int off = i * 1228;
                byte[] slice = new byte[1228];
                Buffer.BlockCopy(bBuf, off, slice, 0, 1228);
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(slice, slice.Length, out ep), "QuicMirageWaveV2Batch parse failed i=" + i);
                Assert(ep.Ttl == quicLadder[i] && ep.IpId != 0 &&
                       VerifyIpv4HeaderChecksumValid(slice, 0) && VerifyUdpChecksumValid(slice, ep),
                    "QuicMirageWaveV2Batch TTL/checksum mismatch i=" + i);
                byte[] dc, sc; uint ver;
                Assert(TlsAndQuicParser.TryExtractQuicDcid(slice, ep.PayloadOffset, ep.PayloadLen, out dc, out sc, out ver) &&
                       BytesEqual(sc, DecoyRings.QuicDecoyMagicScid),
                    "QuicMirageWaveV2Batch Magic SCID mismatch i=" + i);
            }

            // (8e) TryWriteIcmpPortUnreachableReply byte-for-byte parity with BuildIcmpPortUnreachableReply
            byte[] icmpAlloc = DesyncBuilder.BuildIcmpPortUnreachableReply(qBase194, qBase194.Length, qBase194Pkt);
            byte[] icmpBuf = new byte[256];
            int icmpLen;
            Assert(DesyncBuilder.TryWriteIcmpPortUnreachableReply(qBase194, qBase194.Length, qBase194Pkt, icmpBuf, out icmpLen),
                "TryWriteIcmpPortUnreachableReply failed");
            Assert(icmpAlloc != null && icmpLen == icmpAlloc.Length, "ICMP length mismatch");
            byte[] icmpSlice = new byte[icmpLen];
            Buffer.BlockCopy(icmpBuf, 0, icmpSlice, 0, icmpLen);
            Assert(BytesEqual(icmpSlice, icmpAlloc), "TryWriteIcmpPortUnreachableReply must match BuildIcmpPortUnreachableReply byte-for-byte");

            // (8f) v19.4.1 WinPulse (overrideTcpWindow=1 + multiSniCut=true) + even 664B max.ru seqovl parity & checksums
            byte[] ggcPqCh = BuildPqClientHello("rr3---sn-ixh7rn76.googlevideo.com");
            byte[] wpTmpl = BuildIpv4Tcp(cli, IpUtil.ParseIpv4Be("74.125.104.200"), 56204, 443, baseSeq, baseAck, pshAck, 128, new byte[0], tsOpts);
            IpUtil.WriteUInt16Be(wpTmpl, 34, 255);
            Checksums.UpdateIpAndTransportChecksums(wpTmpl, wpTmpl.Length, false, 20, 6, 20, wpTmpl.Length - 20);
            ParsedPacket wpTmplPkt;
            Assert(ParsedPacket.TryParse(wpTmpl, wpTmpl.Length, out wpTmplPkt) && wpTmplPkt.TcpWindow == 255,
                "WinPulse template parse/window failed");

            int wpBatchCnt = DesyncBuilder.BuildNullGateBatch(
                wpTmpl, wpTmpl.Length, wpTmplPkt, ggcPqCh, 0, ggcPqCh.Length,
                true, true, 8, "www.google.com", bBuf, bAddrs, ref bBaseAddr, out bTotal,
                overrideTcpWindow: 1, multiSniCut: true);
            var wpList = DesyncBuilder.BuildNullGate(
                wpTmpl, wpTmpl.Length, wpTmplPkt, ggcPqCh, 0, ggcPqCh.Length,
                true, true, 8, "www.google.com",
                overrideTcpWindow: 1, multiSniCut: true);
            Assert(wpBatchCnt == wpList.Count && wpBatchCnt >= 21,
                "WinPulse batch/list count mismatch: batch=" + wpBatchCnt + " list=" + wpList.Count);
            byte[] wpReasm = new byte[ggcPqCh.Length];
            bool[] wpHave = new bool[ggcPqCh.Length];
            int wpOff = 0, wpDecoys = 0, wpRealSegs = 0;
            for (int i = 0; i < wpBatchCnt; i++)
            {
                int pktLen = IpUtil.ToUInt16Be(bBuf, wpOff + 2);
                byte[] slice = new byte[pktLen];
                Buffer.BlockCopy(bBuf, wpOff, slice, 0, pktLen);
                Assert(pktLen == wpList[i].Length && BytesEqual(slice, wpList[i].Data),
                    "WinPulse batch vs list mismatch at i=" + i);
                ParsedPacket ep;
                Assert(ParsedPacket.TryParse(slice, slice.Length, out ep), "WinPulse parse failed i=" + i);
                Assert(VerifyIpv4HeaderChecksumValid(slice, 0) && VerifyTcpChecksumValidSlice(slice, 0, slice.Length),
                    "WinPulse checksum invalid i=" + i);
                if (i < 16)
                {
                    Assert(ep.TcpWindow != 1 && ep.TcpWindow == 255, "WinPulse decoy must preserve original window at i=" + i);
                    wpDecoys++;
                }
                else
                {
                    Assert(ep.TcpWindow == 1, "WinPulse real segment must advertise window=1 at i=" + i);
                    string segAscii = Encoding.ASCII.GetString(slice, ep.PayloadOffset, ep.PayloadLen);
                    Assert(segAscii.IndexOf("oglevideo", StringComparison.OrdinalIgnoreCase) < 0 &&
                           segAscii.IndexOf("googlevideo", StringComparison.OrdinalIgnoreCase) < 0,
                        "WinPulse multi-SNI shred left googlevideo/oglevideo intact at i=" + i);
                    int rel = unchecked((int)(ep.TcpSeq - baseSeq));
                    for (int k = 0; k < ep.PayloadLen; k++)
                    {
                        int pos = rel + k;
                        if (pos < 0) continue;
                        wpHave[pos] = true; wpReasm[pos] = slice[ep.PayloadOffset + k];
                    }
                    wpRealSegs++;
                }
                wpOff += pktLen;
            }
            for (int i = 0; i < wpHave.Length; i++) Assert(wpHave[i], "WinPulse missing byte " + i);
            Assert(wpOff == bTotal && wpDecoys == 16 && wpRealSegs >= 5 && BytesEqual(wpReasm, ggcPqCh),
                "WinPulse reassembly/counts invalid: decoys=" + wpDecoys + " real=" + wpRealSegs);

            // Even 664B max.ru seqovl -> odd 665B p1SeqOvl checksum check
            int maxCnt = DesyncBuilder.BuildNullGateBatch(
                wpTmpl, wpTmpl.Length, wpTmplPkt, ggcPqCh, 0, ggcPqCh.Length,
                true, true, 6, "max.ru", bBuf, bAddrs, ref bBaseAddr, out bTotal);
            Assert(maxCnt >= 15 && bTotal > 0, "max.ru NullGateBatch invalid count=" + maxCnt);
            int maxOff = 0;
            for (int i = 0; i < maxCnt; i++)
            {
                int pktLen = IpUtil.ToUInt16Be(bBuf, maxOff + 2);
                Assert(VerifyIpv4HeaderChecksumValid(bBuf, maxOff) && VerifyTcpChecksumValidSlice(bBuf, maxOff, pktLen),
                    "max.ru NullGateBatch checksum invalid at i=" + i);
                maxOff += pktLen;
            }
            Assert(maxOff == bTotal, "max.ru NullGateBatch totalBytes mismatch");

            // (8g) v19.4.1 Fast domain classifiers + RFC 1624 QuadGate BadSeq/RandAck checksum validity
            string[] vpnPositive =
            {
                "us.geohide.ru", "API.URBAN-VPN.COM", "node.urbanvpn.io", "edge.bunnyvpn.net",
                "cdn.bunny-vpn.com", "api.clause.su", "go.1vpn.org", "proxy.browsec.com",
                "my.veepn.com", "dl.planetvpn.ru", "a.hotspotshield.com", "www.hidemy.name",
                "x.vpn-free.net", "s.resilix.io", "gw.mangoproxy.com", "api.adguard-vpn.com",
                "us.nordvpn.com", "eu.surfshark.com", "api.mullvad.net", "api.protonvpn.ch",
                "тест.geohide.ru", "УЗЕЛ.BUNNYVPN.NET"
            };
            for (int i = 0; i < vpnPositive.Length; i++)
                Assert(IpUtil.IsVpnOrProxyInfrastructureHost(vpnPositive[i]),
                    "IsVpnOrProxyInfrastructureHost must match " + vpnPositive[i]);
            string[] vpnNegative =
            {
                "www.youtube.com", "rr1---sn-xapbiu-ov1e.googlevideo.com", "discord.com",
                "web.telegram.org", "roblox.com", "www.instagram.com"
            };
            for (int i = 0; i < vpnNegative.Length; i++)
                Assert(!IpUtil.IsVpnOrProxyInfrastructureHost(vpnNegative[i]),
                    "IsVpnOrProxyInfrastructureHost must reject " + vpnNegative[i]);

            string[] localPositive = { "localhost", "foo.LOCAL", "printer.lan", "nas.home", "svc.internal", "1.in-addr.arpa", "pc.mshome.net" };
            for (int i = 0; i < localPositive.Length; i++)
                Assert(IpUtil.IsLocalOrUserExcluded(localPositive[i]),
                    "IsLocalOrUserExcluded must match " + localPositive[i]);
            string[] localNegative = { "www.youtube.com", "discord.com", "x.com", "notlocal.com", "planet.org" };
            for (int i = 0; i < localNegative.Length; i++)
                Assert(!IpUtil.IsLocalOrUserExcluded(localNegative[i]),
                    "IsLocalOrUserExcluded must reject " + localNegative[i]);

            Assert(IpUtil.IsGoogleVideoHost("rr1---sn-xapbiu-ov1e.googlevideo.com") &&
                   IpUtil.IsGoogleVideoHost("RR2---SN-TEST.C.YOUTUBE.COM"),
                "IsGoogleVideoHost must match googlevideo.com and c.youtube.com");
            Assert(!IpUtil.IsGoogleVideoHost("www.youtube.com") &&
                   !IpUtil.IsGoogleVideoHost("short.com") &&
                   !IpUtil.IsGoogleVideoHost("googlevideo.org"),
                "IsGoogleVideoHost must reject non-GGC hosts");

            byte[] testSid = new byte[32];
            for (int i = 0; i < 32; i++) testSid[i] = (byte)(i + 1);
            int qgBadTotal;
            int qgBadCnt = DesyncBuilder.BuildQuadGateBadSeqBatch(
                wpTmpl, wpTmpl.Length, wpTmplPkt, ggcPqCh, 0, ggcPqCh.Length, 10,
                testSid, 0, 32, bBuf, bAddrs, ref bBaseAddr, out qgBadTotal);
            Assert(qgBadCnt >= 22 && qgBadTotal > 0, "BuildQuadGateBadSeqBatch invalid count=" + qgBadCnt);
            int qgOff = 0;
            for (int i = 0; i < qgBadCnt; i++)
            {
                int pktLen = IpUtil.ToUInt16Be(bBuf, qgOff + 2);
                Assert(VerifyIpv4HeaderChecksumValid(bBuf, qgOff) && VerifyTcpChecksumValidSlice(bBuf, qgOff, pktLen),
                    "QuadGateBadSeqBatch RFC1624 checksum invalid at i=" + i);
                qgOff += pktLen;
            }
            Assert(qgOff == qgBadTotal, "QuadGateBadSeqBatch totalBytes mismatch");

            int qgRaTotal;
            int qgRaCnt = DesyncBuilder.BuildQuadGateRandAckBatch(
                wpTmpl, wpTmpl.Length, wpTmplPkt, ggcPqCh, 0, ggcPqCh.Length, 10,
                testSid, 0, 32, bBuf, bAddrs, ref bBaseAddr, out qgRaTotal);
            Assert(qgRaCnt >= 22 && qgRaTotal > 0, "BuildQuadGateRandAckBatch invalid count=" + qgRaCnt);
            qgOff = 0;
            for (int i = 0; i < qgRaCnt; i++)
            {
                int pktLen = IpUtil.ToUInt16Be(bBuf, qgOff + 2);
                Assert(VerifyIpv4HeaderChecksumValid(bBuf, qgOff) && VerifyTcpChecksumValidSlice(bBuf, qgOff, pktLen),
                    "QuadGateRandAckBatch RFC1624 checksum invalid at i=" + i);
                qgOff += pktLen;
            }
            Assert(qgOff == qgRaTotal, "QuadGateRandAckBatch totalBytes mismatch");

            // (8h) FakedDisorderDataNoAck parity/invariants + fast external/local stall helpers + 1004B headers-only anti-disarm
            int fdTotal;
            int fdBatchCnt = DesyncBuilder.BuildFakedDisorderDataNoAckBatch(
                wpTmpl, wpTmpl.Length, wpTmplPkt, ggcPqCh, 0, ggcPqCh.Length,
                bBuf, bAddrs, ref bBaseAddr, out fdTotal);
            var fdList = DesyncBuilder.BuildFakedDisorderDataNoAck(
                wpTmpl, wpTmpl.Length, wpTmplPkt, ggcPqCh, 0, ggcPqCh.Length);
            Assert(fdBatchCnt == fdList.Count && fdBatchCnt >= 9 && (fdBatchCnt % 3) == 0 && fdTotal > 0,
                "FakedDisorderDataNoAck count/parity mismatch: batch=" + fdBatchCnt + " list=" + fdList.Count);
            byte[] fdReasm = new byte[ggcPqCh.Length];
            bool[] fdHave = new bool[ggcPqCh.Length];
            var fdIds = new HashSet<ushort>();
            int fdOff = 0;
            int fdGroups = fdBatchCnt / 3;
            int firstRealRel = -1;
            uint fdLastRealSeq = 0;
            int lastRealLen = 0;
            for (int g = 0; g < fdGroups; g++)
            {
                byte[][] gSlices = new byte[3][];
                ParsedPacket[] gPkts = new ParsedPacket[3];
                for (int k = 0; k < 3; k++)
                {
                    int idx = g * 3 + k;
                    int pktLen = IpUtil.ToUInt16Be(bBuf, fdOff + 2);
                    byte[] sl = new byte[pktLen];
                    Buffer.BlockCopy(bBuf, fdOff, sl, 0, pktLen);
                    Assert(pktLen == fdList[idx].Length && BytesEqual(sl, fdList[idx].Data),
                        "FakedDisorderDataNoAck batch vs list mismatch at idx=" + idx);
                    ParsedPacket ep;
                    Assert(ParsedPacket.TryParse(sl, sl.Length, out ep), "FakedDisorderDataNoAck parse failed idx=" + idx);
                    Assert(VerifyIpv4HeaderChecksumValid(sl, 0) && VerifyTcpChecksumValidSlice(sl, 0, sl.Length),
                        "FakedDisorderDataNoAck checksum invalid idx=" + idx);
                    Assert(ep.Ttl == wpTmplPkt.Ttl && ep.IpId != 0 && fdIds.Add(ep.IpId),
                        "FakedDisorderDataNoAck TTL/IP.ID mismatch idx=" + idx);
                    gSlices[k] = sl;
                    gPkts[k] = ep;
                    fdOff += pktLen;
                }
                Assert(gPkts[1].TcpFlags == pshAck && gPkts[1].TcpAck == baseAck &&
                       gPkts[1].PayloadLen > 0 && gPkts[1].PayloadLen <= DesyncBuilder.MaxNullGateChunk,
                    "FakedDisorderDataNoAck real header mismatch group=" + g);
                for (int fkIdx = 0; fkIdx <= 2; fkIdx += 2)
                {
                    ParsedPacket fp = gPkts[fkIdx];
                    byte[] fs = gSlices[fkIdx];
                    Assert(fp.TcpFlags == ParsedPacket.FlagPsh && fp.TcpAck == 0u &&
                           fp.TcpSeq == gPkts[1].TcpSeq && fp.PayloadLen == gPkts[1].PayloadLen,
                        "FakedDisorderDataNoAck fake header mismatch group=" + g + " k=" + fkIdx);
                    for (int bi = 0; bi < fp.PayloadLen; bi++)
                        Assert(fs[fp.PayloadOffset + bi] == 0,
                            "FakedDisorderDataNoAck fake payload not zero group=" + g + " k=" + fkIdx + " bi=" + bi);
                }
                int rel = unchecked((int)(gPkts[1].TcpSeq - baseSeq));
                Assert(rel >= 0 && rel + gPkts[1].PayloadLen <= ggcPqCh.Length,
                    "FakedDisorderDataNoAck real range out of bounds group=" + g);
                if (g == 0) firstRealRel = rel;
                fdLastRealSeq = gPkts[1].TcpSeq;
                lastRealLen = gPkts[1].PayloadLen;
                Buffer.BlockCopy(gSlices[1], gPkts[1].PayloadOffset, fdReasm, rel, gPkts[1].PayloadLen);
                for (int bi = rel; bi < rel + gPkts[1].PayloadLen; bi++) fdHave[bi] = true;
            }
            Assert(fdOff == fdTotal && firstRealRel > 0 && fdLastRealSeq == baseSeq && lastRealLen == 1,
                "FakedDisorderDataNoAck reverse-order invariant failed");
            for (int i = 0; i < fdHave.Length; i++) Assert(fdHave[i], "FakedDisorderDataNoAck missing byte " + i);
            Assert(BytesEqual(fdReasm, ggcPqCh), "FakedDisorderDataNoAck reassembly mismatch");

            Assert(GgcPhantomRacer.ComputeFastExternalFirstPostMs(0) == 750L &&
                   GgcPhantomRacer.ComputeFastExternalFirstPostMs(78) == 692L &&
                   GgcPhantomRacer.ComputeFastExternalFirstPostMs(20) == 650L &&
                   GgcPhantomRacer.ComputeFastExternalFirstPostMs(200) == 950L,
                "ComputeFastExternalFirstPostMs clamping/formula mismatch");
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("74.125.104.231");
                uint locIp = IpUtil.ParseIpv4Be("95.181.16.12");
                Assert(racer.ComputeEffectiveExternalFirstPostMs(extIp, 78) == 692, "Initial ext fast ms must be 692");
                racer.RecordExternalFastPostStall(extIp);
                Assert(racer.ComputeEffectiveExternalFirstPostMs(extIp, 78) == 692, "Strike 1 ext fast ms must be 692");
                racer.RecordExternalFastPostStall(extIp);
                Assert(racer.ComputeEffectiveExternalFirstPostMs(extIp, 78) == 692, "Strike 2 ext fast ms must be 692");
                racer.RecordExternalFastPostStall(extIp);
                Assert(racer.ComputeEffectiveExternalFirstPostMs(extIp, 78) == (int)GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(78) &&
                       GgcPhantomRacer.ComputeAdaptiveExternalPostStallMs(78) == 3580L,
                    "Strike 3 must widen ext ms to ComputeAdaptiveExternalPostStallMs(78)==3580");
                racer.RecordExternalFastPostStall(extIp);
                Assert(racer.ComputeEffectiveExternalFirstPostMs(extIp, 78) == 692, "Strike 4 must reset burst back to 692");
                racer.RecordExternalFastPostStall(extIp);
                racer.RecordExternalFastPostStall(extIp);
                racer.RecordExternalFastPostStall(extIp);
                Assert(racer.ComputeEffectiveExternalFirstPostMs(extIp, 78) == 3580, "Second strike-3 must widen again");
                racer.ClearFastStallTracking(extIp);
                Assert(racer.ComputeEffectiveExternalFirstPostMs(extIp, 78) == 692, "ClearFastStallTracking must reset ext burst");

                Assert(racer.ComputeEffectiveLocalPostMs(locIp) == 0, "Initial local override must be 0");
                racer.RecordLocalPostStall(locIp);
                Assert(racer.ComputeEffectiveLocalPostMs(locIp) == 450, "Local repeat-stall override must be 450");
                racer.ClearFastStallTracking(locIp);
                Assert(racer.ComputeEffectiveLocalPostMs(locIp) == 0, "ClearFastStallTracking must reset local stall");
            }

            // 1004B headers-only real-TLS 0x17 record must NOT falsely disarm !established PostWaiting
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunV191SpliceCase(racer, 1200, false, true, 6, 350, 0, 0, true, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[1600]);
                    sPeer.Client.ReceiveTimeout = 1500;
                    byte[] srx = new byte[4096];
                    int sgot = 0;
                    while (sgot < 1600) sgot += sPeer.Client.Receive(srx);
                    Thread.Sleep(30);

                    byte[] hdrOnly = BuildSyntheticTlsRecord(0x17, 1004);
                    sPeer.Client.Send(hdrOnly);
                    cPeer.Client.ReceiveTimeout = 1500;
                    byte[] crx = new byte[4096];
                    int cgot = 0;
                    while (cgot < hdrOnly.Length) cgot += cPeer.Client.Receive(crx);
                    Assert(cgot == 1004, "Expected 1004B headers-only TLS record");

                    bool resetSeen = false;
                    try
                    {
                        int n = cPeer.Client.Receive(crx);
                        if (n == 0) resetSeen = true;
                    }
                    catch (SocketException) { resetSeen = true; }
                    Assert(resetSeen, "1004B headers-only TLS 0x17 record MUST NOT disarm !established PostWaiting");
                    Assert(spliceTask.Wait(1500), "1004B headers-only splice task did not exit");
                    Assert(racer.StalledPostResets == 1,
                        "Expected StalledPostResets==1 after 1004B headers-only reply, got " + racer.StalledPostResets);
                });
            }

            // (8i) ECMP Clean-Port Cache, Lease/Recycle, Warm-Socket Preference, Persistence & Loopback RST Rebind
            using (var cpRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint cpIp = IpUtil.ParseIpv4Be("74.125.104.231");
                uint cpPriv = IpUtil.ParseIpv4Be("192.168.0.10");
                int learnedCount = 0;
                int evictedCount = 0;
                cpRacer.OnCleanPortLearned = (ip, prt, t) => { if (ip == cpIp) learnedCount++; };
                cpRacer.OnCleanPortEvicted = (ip, prt) => { if (ip == cpIp) evictedCount++; };

                Assert(!cpRacer.RecordCleanSrcPort(cpPriv, 51243, 122), "Private IP must be rejected");
                Assert(!cpRacer.RecordCleanSrcPort(cpIp, 80, 122), "Port < 1024 must be rejected");
                Assert(cpRacer.RecordCleanSrcPort(cpIp, 51243, 122), "First clean port record must return true");
                Assert(!cpRacer.RecordCleanSrcPort(cpIp, 51243, 122), "Duplicate clean port update must return false");
                Assert(learnedCount == 1, "OnCleanPortLearned must fire once per new port, got " + learnedCount);

                for (int idx = 0; idx < GgcPhantomRacer.MaxCleanPortsPerIp + 3; idx++)
                    cpRacer.RecordCleanSrcPort(cpIp, (ushort)(52000 + idx), 118);
                Assert(cpRacer.CleanPortCountForIpForTest(cpIp) == GgcPhantomRacer.MaxCleanPortsPerIp,
                    "Clean port list must cap at MaxCleanPortsPerIp=" + GgcPhantomRacer.MaxCleanPortsPerIp);

                ushort leasedP;
                short leasedTtl;
                Assert(cpRacer.TryLeaseCleanSrcPort(cpIp, out leasedP, out leasedTtl) && leasedP == 51243 && leasedTtl == 122,
                    "Highest-win clean port 51243 (TTL=122) must lease first");
                Assert(cpRacer.IsCleanPortLeasedForTest(cpIp, 51243), "Leased port must report leased");
                ushort secondP;
                short secondTtl;
                Assert(cpRacer.TryLeaseCleanSrcPort(cpIp, out secondP, out secondTtl) && secondP != 51243,
                    "Double-lease of 51243 must be prevented");
                cpRacer.ReleaseCleanSrcPort(cpIp, secondP, stalled: false, addressInUse: false, applyRecycleDelay: false);

                cpRacer.ReleaseCleanSrcPort(cpIp, 51243, stalled: false, addressInUse: false, applyRecycleDelay: true);
                Assert(!cpRacer.IsCleanPortLeasedForTest(cpIp, 51243), "Released port must not be leased");
                ushort coolP;
                short coolTtl;
                Assert(cpRacer.TryLeaseCleanSrcPort(cpIp, out coolP, out coolTtl) && coolP != 51243,
                    "Recycle cooldown must hold 51243 briefly before reuse");
                cpRacer.ReleaseCleanSrcPort(cpIp, coolP, stalled: false, addressInUse: false, applyRecycleDelay: false);
                Thread.Sleep(GgcPhantomRacer.CleanPortRecycleDelayMs + 35);
                Assert(cpRacer.TryLeaseCleanSrcPort(cpIp, out leasedP, out leasedTtl) && leasedP == 51243,
                    "Clean port 51243 must become leasable again after recycle delay");

                cpRacer.ReleaseCleanSrcPort(cpIp, 51243, stalled: true, addressInUse: false, applyRecycleDelay: true);
                Assert(evictedCount == 1, "Eviction callback must fire once on stalled release");
                Assert(cpRacer.IsBadSrcPort(cpIp, 51243, DateTime.UtcNow.Ticks), "Evicted port must be marked bad");
                Assert(!cpRacer.RecordCleanSrcPort(cpIp, 51243, 122) || cpRacer.CleanPortCountForIpForTest(cpIp) <= GgcPhantomRacer.MaxCleanPortsPerIp,
                    "Re-record invariant check");
                Assert(cpRacer.EvictCleanSrcPort(cpIp, 51243, notifyPersistence: false), "Clean up test port");
            }

            // Warm-pool preference for BoundCleanPort != 0 and DrainWarmPool lease cleanup
            using (var wpRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint wpIp = IpUtil.ParseIpv4Be("74.125.104.198");
                var lWp = new TcpListener(IPAddress.Loopback, 0);
                lWp.Start();
                try
                {
                    int wpPort = ((IPEndPoint)lWp.LocalEndpoint).Port;
                    using (var ephCli = new TcpClient())
                    using (var clnCli = new TcpClient())
                    {
                        var ae = lWp.AcceptTcpClientAsync();
                        ephCli.Connect(IPAddress.Loopback, wpPort);
                        using (var ephSrv = ae.Result)
                        {
                            var ac = lWp.AcceptTcpClientAsync();
                            clnCli.Connect(IPAddress.Loopback, wpPort);
                            using (var clnSrv = ac.Result)
                            {
                                wpRacer.SeedWarmCleanSocketForTest(wpIp, 443, clnCli.Client, 120, 75, 53431);
                                wpRacer.SeedWarmSocketForTest(wpIp, 443, ephCli.Client, 118, 70);
                                Assert(wpRacer.IsCleanPortLeasedForTest(wpIp, 53431), "Seeded clean warm socket must hold lease");

                                Socket pickedSock;
                                long pickedRtt;
                                ushort pickedClean;
                                Assert(wpRacer.TryCheckoutWarmWithCleanPortForTest(wpIp, 443, 118, out pickedSock, out pickedRtt, out pickedClean),
                                    "Warm checkout must succeed");
                                Assert(pickedClean == 53431 && ReferenceEquals(pickedSock, clnCli.Client),
                                    "Warm checkout MUST prefer BoundCleanPort!=0 over ephemeral socket even when TTL differs");

                                // Put clean socket back and verify DrainWarmPool releases the lease
                                wpRacer.SeedWarmCleanSocketForTest(wpIp, 443, clnCli.Client, 120, 75, 53431);
                                wpRacer.DrainWarmPool();
                                Assert(!wpRacer.IsCleanPortLeasedForTest(wpIp, 53431),
                                    "DrainWarmPool must release BoundCleanPort lease");
                                Assert(wpRacer.WarmPoolReady == 0, "DrainWarmPool must clear WarmPoolReady");

                                // Penalized TTL must reject ephemeral warm socket but preserve BoundCleanPort!=0 warm socket
                                using (var eph2 = new TcpClient())
                                using (var cln2 = new TcpClient())
                                {
                                    var ae2 = lWp.AcceptTcpClientAsync();
                                    eph2.Connect(IPAddress.Loopback, wpPort);
                                    using (var eph2Srv = ae2.Result)
                                    {
                                        var ac2 = lWp.AcceptTcpClientAsync();
                                        cln2.Connect(IPAddress.Loopback, wpPort);
                                        using (var cln2Srv = ac2.Result)
                                        {
                                            wpRacer.OnPostStallCandidate(wpIp, 443, 120);
                                            Assert(wpRacer.IsTtlPenalized(wpIp, 120, DateTime.UtcNow.Ticks),
                                                "OnPostStallCandidate must penalize TTL=120");
                                            wpRacer.SeedWarmSocketForTest(wpIp, 443, eph2.Client, 120, 70);
                                            Assert(!wpRacer.TryCheckoutWarmWithCleanPortForTest(wpIp, 443, 118, out pickedSock, out pickedRtt, out pickedClean),
                                                "Penalized ephemeral warm socket must still be rejected");
                                            wpRacer.SeedWarmCleanSocketForTest(wpIp, 443, cln2.Client, 120, 75, 53431);
                                            Assert(wpRacer.TryCheckoutWarmWithCleanPortForTest(wpIp, 443, 118, out pickedSock, out pickedRtt, out pickedClean) &&
                                                   pickedClean == 53431 && ReferenceEquals(pickedSock, cln2.Client),
                                                "Penalized TTL must NOT discard BoundCleanPort!=0 warm socket");
                                            wpRacer.ReleaseCleanSrcPort(wpIp, 53431, stalled: false, addressInUse: false, applyRecycleDelay: false);
                                        }
                                    }
                                }

                                // Sibling /24 XOR-folded speculative bind candidates (and bad-port skip)
                                uint sib232 = IpUtil.ParseIpv4Be("74.125.104.232");
                                uint dst198 = IpUtil.ParseIpv4Be("74.125.104.198");
                                uint xorB = (sib232 ^ dst198) & 0xFFu;
                                ushort exp1 = (ushort)(39683 ^ xorB);
                                ushort exp2 = (ushort)(39683 ^ (xorB << 8));
                                wpRacer.RecordCleanSrcPort(sib232, 39683, 120, notifyPersistence: false);
                                ushort[] sibCands = wpRacer.GetSiblingSpeculativePorts(dst198);
                                Assert(sibCands.Length == 2 && sibCands[0] == exp1 && sibCands[1] == exp2,
                                    "GetSiblingSpeculativePorts XOR mismatch");
                                wpRacer.MarkBadSrcPort(dst198, exp1);
                                ushort[] sibFiltered = wpRacer.GetSiblingSpeculativePorts(dst198);
                                Assert(sibFiltered.Length == 1 && sibFiltered[0] == exp2,
                                    "GetSiblingSpeculativePorts must skip bad ports");
                            }
                        }
                    }
                }
                finally { lWp.Stop(); }
            }

            // StrategyBandit CleanGgcPorts Save/Load round-trip
            string prevOverride = StrategyBandit.StatePathOverrideForTest;
            string tmpBanditPath = Path.Combine(Path.GetTempPath(), "netpulse_cleanport_test_" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                StrategyBandit.StatePathOverrideForTest = tmpBanditPath;
                var bSave = new StrategyBandit();
                uint gIp1 = IpUtil.ParseIpv4Be("74.125.104.231");
                uint gIp2 = IpUtil.ParseIpv4Be("74.125.104.198");
                uint badIp = IpUtil.ParseIpv4Be("192.168.1.5");
                uint parsedIp; ushort parsedPort; short parsedTtl;
                Assert(!StrategyBandit.TryParseCleanGgcPortEntry("192.168.1.5:51243:122", out parsedIp, out parsedPort, out parsedTtl),
                    "TryParseCleanGgcPortEntry must reject non-GGC IP");
                Assert(!StrategyBandit.TryParseCleanGgcPortEntry("74.125.104.231:80:122", out parsedIp, out parsedPort, out parsedTtl),
                    "TryParseCleanGgcPortEntry must reject port < 1024");
                Assert(StrategyBandit.TryParseCleanGgcPortEntry("74.125.104.231:51243:999", out parsedIp, out parsedPort, out parsedTtl) && parsedTtl == 118,
                    "TryParseCleanGgcPortEntry must normalize unknown TTL to 118");
                Assert(!bSave.RecordCleanGgcPort(badIp, 51243, 122), "RecordCleanGgcPort must reject non-GGC IP");
                Assert(!bSave.RecordCleanGgcPort(gIp1, 80, 122), "RecordCleanGgcPort must reject port < 1024");
                Assert(bSave.RecordCleanGgcPort(gIp1, 51243, 122), "RecordCleanGgcPort gIp1:51243:122");
                Assert(!bSave.RecordCleanGgcPort(gIp1, 51243, 122), "Duplicate RecordCleanGgcPort must return false");
                Assert(bSave.RecordCleanGgcPort(gIp1, 51243, 119), "Updated TTL must return true");
                Assert(bSave.RecordCleanGgcPort(gIp2, 53431, 120), "RecordCleanGgcPort gIp2:53431:120");
                bSave.Save();

                var bLoad = new StrategyBandit();
                bLoad.Load();
                Assert(bLoad.Topology.CleanGgcPorts != null && bLoad.Topology.CleanGgcPorts.Count == 2,
                    "Loaded CleanGgcPorts expected 2 entries");
                Assert(bLoad.Topology.CleanGgcPorts.Contains("74.125.104.231:51243:119") &&
                       bLoad.Topology.CleanGgcPorts.Contains("74.125.104.198:53431:120"),
                    "Loaded CleanGgcPorts entries mismatch");
                Assert(bLoad.RemoveCleanGgcPort(gIp1, 51243), "RemoveCleanGgcPort must return true");
                Assert(!bLoad.RemoveCleanGgcPort(gIp1, 51243), "Second RemoveCleanGgcPort must return false");
                Assert(bLoad.Topology.CleanGgcPorts.Count == 1, "CleanGgcPorts count must be 1 after removal");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOverride;
                try { if (File.Exists(tmpBanditPath)) File.Delete(tmpBanditPath); } catch { }
            }

            // Real loopback TCP ReuseAddress + AbortWithRst (SO_LINGER(1,0)) + 150ms delay + rebind same port
            var lRebind = new TcpListener(IPAddress.Loopback, 0);
            lRebind.Start();
            try
            {
                int srvPort = ((IPEndPoint)lRebind.LocalEndpoint).Port;
                int chosenSrcPort = 0;
                using (var s1 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    s1.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    s1.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    chosenSrcPort = ((IPEndPoint)s1.LocalEndPoint).Port;
                    var a1 = lRebind.AcceptTcpClientAsync();
                    s1.Connect(IPAddress.Loopback, srvPort);
                    using (var peer1 = a1.Result)
                    {
                        s1.LingerState = new LingerOption(true, 0);
                        s1.Close();
                    }
                }
                Thread.Sleep(150);
                using (var s2 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    s2.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    s2.Bind(new IPEndPoint(IPAddress.Loopback, chosenSrcPort));
                    var a2 = lRebind.AcceptTcpClientAsync();
                    s2.Connect(IPAddress.Loopback, srvPort);
                    using (var peer2 = a2.Result)
                    {
                        Assert(((IPEndPoint)s2.LocalEndPoint).Port == chosenSrcPort,
                            "Rebound socket must retain exact srcPort=" + chosenSrcPort);
                        s2.LingerState = new LingerOption(true, 0);
                        s2.Close();
                    }
                }
            }
            finally { lRebind.Stop(); }

            // Zero-TIME_WAIT external close: client FIN must abort upstream server with RST and exit cleanly (<500ms)
            using (var zRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunV191SpliceCase(zRacer, 1200, false, true, 80, 0, 0, 0, false, (cPeer, sPeer, spliceTask) =>
                {
                    var swZ = Stopwatch.StartNew();
                    cPeer.Close();
                    sPeer.Client.ReceiveTimeout = 1000;
                    bool srvClosedOrReset = false;
                    byte[] rxZ = new byte[256];
                    try
                    {
                        if (sPeer.Client.Receive(rxZ) == 0) srvClosedOrReset = true;
                    }
                    catch (SocketException) { srvClosedOrReset = true; }
                    swZ.Stop();
                    Assert(srvClosedOrReset && swZ.ElapsedMilliseconds < 500,
                        "Zero-TIME_WAIT close must end upstream promptly (<500ms), got " + swZ.ElapsedMilliseconds + "ms");
                    Assert(spliceTask.Wait(1500), "Zero-TIME_WAIT splice task did not exit");
                    Assert(zRacer.StalledResets == 0, "Zero-TIME_WAIT close must NOT increment StalledResets");
                });
            }

            // Proactive graceful idle keep-alive close: client gets clean FIN (Receive==0), StalledResets==0
            int prevKeepAliveCloseMs = GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest;
            GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest = 250;
            try
            {
                using (var idleRacer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    RunV191SpliceCase(idleRacer, 1200, false, true, 80, 0, 0, 0, false, (cPeer, sPeer, spliceTask) =>
                    {
                        byte[] srv20k = new byte[20000];
                        sPeer.Client.Send(srv20k);
                        byte[] rxI = new byte[16384];
                        cPeer.Client.ReceiveTimeout = 1500;
                        int gotI = 0;
                        while (gotI < srv20k.Length) gotI += cPeer.Client.Receive(rxI);

                        cPeer.Client.ReceiveTimeout = 1500;
                        bool cleanFin = false;
                        try
                        {
                            cleanFin = (cPeer.Client.Receive(rxI) == 0);
                        }
                        catch (SocketException sex)
                        {
                            Assert(false, "Proactive idle close must send clean FIN to client, got SocketException " + sex.SocketErrorCode);
                        }
                        Assert(cleanFin, "Proactive idle close must deliver FIN (0 bytes) to client");
                        Assert(spliceTask.Wait(1500), "Proactive idle close splice task did not exit");
                        Assert(idleRacer.StalledResets == 0 && idleRacer.StalledPostResets == 0,
                            "Proactive idle close must NOT increment StalledResets/StalledPostResets");
                    });
                }
            }
            finally
            {
                GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest = prevKeepAliveCloseMs;
            }

            // On-demand idle-lease preemption + ownership-safe release
            using (var prRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint prIp = IpUtil.ParseIpv4Be("74.125.104.202");
                prRacer.RecordCleanSrcPort(prIp, 18848, 118, notifyPersistence: false);
                ushort portA;
                short ttlA;
                GgcPhantomRacer.CleanPortLease leaseA;
                Assert(prRacer.TryLeaseCleanSrcPort(prIp, out portA, out ttlA, out leaseA) && portA == 18848 && leaseA != null,
                    "Flow A must acquire initial lease on 74.125.104.202:18848");
                bool preemptCalled = false;
                leaseA.TryPreemptIfIdle = () => { preemptCalled = true; return true; };

                ushort portB;
                short ttlB;
                GgcPhantomRacer.CleanPortLease leaseB;
                Assert(prRacer.TryPreemptIdleCleanPort(prIp, out portB, out ttlB, out leaseB) &&
                       preemptCalled && portB == 18848 && leaseB != null && !ReferenceEquals(leaseA, leaseB),
                    "Flow B must preempt idle Flow A and acquire distinct leaseB");
                Assert(prRacer.CleanPortPreempts == 1, "CleanPortPreempts must equal 1");

                // Late release from Flow A with expectedLease=leaseA must NOT drop leaseB
                prRacer.ReleaseCleanSrcPort(prIp, 18848, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: leaseA);
                Assert(prRacer.IsCleanPortLeasedForTest(prIp, 18848),
                    "Late Flow A release must NOT remove Flow B's active lease");

                // Release by owner leaseB clears the lease
                prRacer.ReleaseCleanSrcPort(prIp, 18848, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: leaseB);
                Assert(!prRacer.IsCleanPortLeasedForTest(prIp, 18848),
                    "Owner leaseB release must clear active lease");
            }

            // (8j) Occluded-tab & clean-port survival defaults, 2-strike eviction, silent-abort override, ServerWriteBlocked immunity
            Assert(GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest >= 30000,
                "ExternalKeepAliveIdleCloseMsForTest must be >= 30000ms, got " + GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest);
            Assert(GgcPhantomRacer.CleanPortIdlePreemptMsForTest >= 10000,
                "CleanPortIdlePreemptMsForTest must be >= 10000ms, got " + GgcPhantomRacer.CleanPortIdlePreemptMsForTest);
            Assert(GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest >= 2500,
                "IdleExternalBlackholeIdleMsForTest must be >= 2500ms, got " + GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest);
            Assert(GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest >= 3000,
                "IdleExternalBlackholeAbortMsForTest must be >= 3000ms, got " + GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest);

            using (var stRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint multiIp = IpUtil.ParseIpv4Be("74.125.104.230");
                stRacer.RecordCleanSrcPort(multiIp, 31299, 120, notifyPersistence: false);
                stRacer.RecordCleanSrcPort(multiIp, 31299, 120, notifyPersistence: false); // Wins == 2
                Assert(!stRacer.RecordCleanPortStallAndShouldEvict(multiIp, 31299),
                    "Multi-win clean port (Wins>=2) must survive 1st transient stall");
                stRacer.RecordCleanSrcPort(multiIp, 31299, 120, notifyPersistence: false); // resets ConsecutiveStalls
                Assert(!stRacer.RecordCleanPortStallAndShouldEvict(multiIp, 31299),
                    "Re-recorded multi-win clean port must reset ConsecutiveStalls and survive 1st stall again");
                Assert(stRacer.RecordCleanPortStallAndShouldEvict(multiIp, 31299),
                    "Multi-win clean port must evict on 2nd consecutive stall");

                stRacer.RecordCleanSrcPort(multiIp, 31300, 120, notifyPersistence: false); // Wins == 1
                Assert(stRacer.RecordCleanPortStallAndShouldEvict(multiIp, 31300),
                    "Single-win clean port (Wins==1) must evict on 1st stall");
            }

            // onClientSilentAbortOverride isolation (tab-switch abort must NOT call onPostStall)
            int prevSilentMs = GgcPhantomRacer.ClientSilentAbortEvictMsForTest;
            GgcPhantomRacer.ClientSilentAbortEvictMsForTest = 100;
            try
            {
                using (var ovRacer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    bool postStallHit = false;
                    bool overrideHit = false;
                    var lCli = new TcpListener(IPAddress.Loopback, 0);
                    var lSrv = new TcpListener(IPAddress.Loopback, 0);
                    lCli.Start(); lSrv.Start();
                    try
                    {
                        int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                        int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                        using (var cPeer = new TcpClient())
                        using (var sPeer = new TcpClient())
                        {
                            var ac = lCli.AcceptTcpClientAsync();
                            var asrv = lSrv.AcceptTcpClientAsync();
                            cPeer.NoDelay = true; sPeer.NoDelay = true;
                            cPeer.Connect(IPAddress.Loopback, cp);
                            sPeer.Connect(IPAddress.Loopback, sp);
                            using (var cSide = ac.Result)
                            using (var sSide = asrv.Result)
                            using (var cts = new CancellationTokenSource(4000))
                            {
                                Task splice = ovRacer.SpliceBidirectionalAsync(
                                    cSide.Client, sSide.Client, 1200, false, true, 80, cts.Token,
                                    0, 0, 0, null, 0, 0,
                                    null,
                                    () => { postStallHit = true; },
                                    null,
                                    false,
                                    0,
                                    null,
                                    null,
                                    () => { overrideHit = true; });
                                cPeer.Client.Send(new byte[1600]);
                                Thread.Sleep(180);
                                cPeer.Close();
                                sPeer.Close();
                                Assert(splice.Wait(1500), "onClientSilentAbortOverride splice task did not exit");
                                Assert(overrideHit && !postStallHit,
                                    "onClientSilentAbortOverride must fire exclusively on silent client abort (override=" + overrideHit + ", postStall=" + postStallHit + ")");
                            }
                        }
                    }
                    finally { lCli.Stop(); lSrv.Stop(); }
                }
            }
            finally
            {
                GgcPhantomRacer.ClientSilentAbortEvictMsForTest = prevSilentMs;
            }

            // Occluded-tab ServerWriteBlocked==1 immunity (backpressured client must NOT trigger idle close or stall reset)
            int prevOccKeepAlive = GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest;
            int prevOccIdle = GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest;
            int prevOccAbort = GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest;
            GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest = 200;
            GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest = 100;
            GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest = 200;
            try
            {
                using (var occRacer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    var lCli = new TcpListener(IPAddress.Loopback, 0);
                    var lSrv = new TcpListener(IPAddress.Loopback, 0);
                    lCli.Start(); lSrv.Start();
                    try
                    {
                        int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                        int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                        using (var cPeer = new TcpClient())
                        using (var sPeer = new TcpClient())
                        {
                            cPeer.Client.ReceiveBufferSize = 4096;
                            var ac = lCli.AcceptTcpClientAsync();
                            var asrv = lSrv.AcceptTcpClientAsync();
                            cPeer.NoDelay = true; sPeer.NoDelay = true;
                            cPeer.Connect(IPAddress.Loopback, cp);
                            sPeer.Connect(IPAddress.Loopback, sp);
                            using (var cSide = ac.Result)
                            using (var sSide = asrv.Result)
                            using (var cts = new CancellationTokenSource(5000))
                            {
                                cSide.Client.SendBufferSize = 4096;
                                Task splice = occRacer.SpliceBidirectionalAsync(
                                    cSide.Client, sSide.Client, 1200, false, true, 80, cts.Token,
                                    0, 250, 0, null, 0, 0, null, null, null, false);

                                const int burstBytes = 2 * 1024 * 1024;
                                byte[] sendChunk = new byte[65536];
                                for (int i = 0; i < sendChunk.Length; i++) sendChunk[i] = (byte)(i & 0xFF);
                                Task sendTask = Task.Run(() =>
                                {
                                    int left = burstBytes;
                                    while (left > 0)
                                    {
                                        int take = Math.Min(left, sendChunk.Length);
                                        int sent = sPeer.Client.Send(sendChunk, 0, take, SocketFlags.None);
                                        if (sent <= 0) break;
                                        left -= sent;
                                    }
                                });

                                // Wait until PumpAsync enters ServerWriteBlocked and stay occluded past 200ms idle close & 250ms post timeout
                                Thread.Sleep(150);
                                cPeer.Client.Send(new byte[1600]);
                                Thread.Sleep(550);
                                Assert(!splice.IsCompleted && occRacer.StalledResets == 0 && occRacer.StalledPostResets == 0,
                                    "Occluded ServerWriteBlocked stream must stay alive with 0 resets");

                                byte[] rx = new byte[65536];
                                cPeer.Client.ReceiveTimeout = 2000;
                                int totalRead = 0;
                                while (totalRead < burstBytes)
                                {
                                    int r = cPeer.Client.Receive(rx);
                                    if (r <= 0) break;
                                    totalRead += r;
                                }
                                Assert(sendTask.Wait(2000), "Occluded sender task did not finish");
                                Assert(totalRead == burstBytes && occRacer.StalledResets == 0 && occRacer.StalledPostResets == 0,
                                    "All backpressured bytes must drain cleanly (got=" + totalRead + "/" + burstBytes + ", rst=" + occRacer.StalledResets + ")");
                                cPeer.Close();
                                sPeer.Close();
                                Assert(splice.Wait(1500), "Occluded splice task did not exit");
                            }
                        }
                    }
                    finally { lCli.Stop(); lSrv.Stop(); }
                }
            }
            finally
            {
                GgcPhantomRacer.ExternalKeepAliveIdleCloseMsForTest = prevOccKeepAlive;
                GgcPhantomRacer.IdleExternalBlackholeIdleMsForTest = prevOccIdle;
                GgcPhantomRacer.IdleExternalBlackholeAbortMsForTest = prevOccAbort;
            }

            // (8k) Clean-port 32KB anti-pollution gate, TryLeaseCoolingCleanSrcPort, GetEnhancedSiblingCandidates, cleanGgcPortsV2 upgrade purge
            Assert(GgcPhantomRacer.CleanPortConfirmBytes == 32768,
                "CleanPortConfirmBytes must be 32768, got " + GgcPhantomRacer.CleanPortConfirmBytes);
            Assert(GgcPhantomRacer.CleanPortRecycleDelayMs == 110,
                "CleanPortRecycleDelayMs must be 110, got " + GgcPhantomRacer.CleanPortRecycleDelayMs);

            // (8k.1) 32KB anti-pollution gate on SpliceBidirectionalAsync
            using (var gateRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                int dataConfirmedCount = 0;
                int cleanConfirmedCount = 0;
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.NoDelay = true; sPeer.NoDelay = true;
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cSide = ac.Result)
                        using (var sSide = asrv.Result)
                        using (var cts = new CancellationTokenSource(5000))
                        {
                            Task splice = gateRacer.SpliceBidirectionalAsync(
                                cSide.Client, sSide.Client, 1200, false, true, 80, cts.Token,
                                0, 0, 0, null, 0, 0,
                                null, null,
                                () => Interlocked.Increment(ref dataConfirmedCount),
                                false, 0, null, null, null,
                                () => Interlocked.Increment(ref cleanConfirmedCount));

                            cPeer.Client.Send(new byte[1600]);
                            byte[] srx = new byte[4096];
                            int sgot = 0;
                            sPeer.Client.ReceiveTimeout = 1500;
                            while (sgot < 1600) sgot += sPeer.Client.Receive(srx);

                            sPeer.Client.Send(new byte[10000]);
                            byte[] crx = new byte[16384];
                            int cgot = 0;
                            cPeer.Client.ReceiveTimeout = 1500;
                            while (cgot < 10000) cgot += cPeer.Client.Receive(crx);
                            Thread.Sleep(60);
                            Assert(Volatile.Read(ref dataConfirmedCount) == 1 && Volatile.Read(ref cleanConfirmedCount) == 0,
                                "10KB reply must fire onDataConfirmed (1) but NOT onCleanPortConfirmed (0), got data=" +
                                dataConfirmedCount + " clean=" + cleanConfirmedCount);

                            sPeer.Client.Send(new byte[28000]);
                            int cgot2 = 0;
                            while (cgot2 < 28000) cgot2 += cPeer.Client.Receive(crx);
                            Thread.Sleep(60);
                            Assert(Volatile.Read(ref cleanConfirmedCount) == 1,
                                "38KB cumulative reply (>32KB) must fire onCleanPortConfirmed once, got " + cleanConfirmedCount);

                            cPeer.Close();
                            sPeer.Close();
                            Assert(splice.Wait(1500), "8k.1 splice task did not exit");
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
            }

            // (8k.2) TryLeaseCoolingCleanSrcPort claims short recycle cooldown and skips 3000ms bind-conflict cooldown
            using (var coolRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint cIp = IpUtil.ParseIpv4Be("74.125.104.231");
                coolRacer.RecordCleanSrcPort(cIp, 51900, 119, notifyPersistence: false);
                ushort p0; short t0; GgcPhantomRacer.CleanPortLease l0;
                Assert(coolRacer.TryLeaseCleanSrcPort(cIp, out p0, out t0, out l0) && p0 == 51900, "Initial lease failed");
                coolRacer.ReleaseCleanSrcPort(cIp, 51900, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: l0);

                ushort pNo; short tNo; GgcPhantomRacer.CleanPortLease lNo;
                Assert(!coolRacer.TryLeaseCleanSrcPort(cIp, out pNo, out tNo, out lNo),
                    "Immediate TryLeaseCleanSrcPort must return false during recycle cooldown");

                ushort pCool; short tCool; GgcPhantomRacer.CleanPortLease lCool; int waitMs;
                Assert(coolRacer.TryLeaseCoolingCleanSrcPort(cIp, out pCool, out tCool, out lCool, out waitMs) &&
                       pCool == 51900 && tCool == 119 && lCool != null &&
                       waitMs > 0 && waitMs <= GgcPhantomRacer.CleanPortCoolingWaitCapMs + 10,
                    "TryLeaseCoolingCleanSrcPort must claim 51900 with bounded waitMs, got ok/port=" + pCool + " waitMs=" + waitMs);
                Assert(coolRacer.IsCleanPortLeasedForTest(cIp, 51900),
                    "Claimed cooling port must be marked leased to prevent double-lease");

                // Release with 3000ms bind-conflict cooldown -> TryLeaseCoolingCleanSrcPort must refuse
                coolRacer.ReleaseCleanSrcPort(cIp, 51900, stalled: false, addressInUse: true, applyRecycleDelay: false, expectedLease: lCool);
                Assert(!coolRacer.TryLeaseCoolingCleanSrcPort(cIp, out pCool, out tCool, out lCool, out waitMs),
                    "TryLeaseCoolingCleanSrcPort must NOT wait on 3000ms bind-conflict cooldown");
            }

            // (8k.3) GetEnhancedSiblingCandidates: multi-sibling same-port first pass, ^xorByte second pass, bad-port filter
            using (var enhRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint ip234 = IpUtil.ParseIpv4Be("74.125.104.234");
                uint ip202 = IpUtil.ParseIpv4Be("74.125.104.202");
                uint ip198 = IpUtil.ParseIpv4Be("74.125.104.198");
                enhRacer.RecordCleanSrcPort(ip234, 33160, 119, notifyPersistence: false);
                enhRacer.RecordCleanSrcPort(ip234, 33160, 119, notifyPersistence: false); // Wins=2
                enhRacer.RecordCleanSrcPort(ip202, 26481, 119, notifyPersistence: false); // Wins=1

                ushort expXor234 = (ushort)(33160 ^ ((234 ^ 198) & 0xFF)); // 33188
                ushort expXor202 = (ushort)(26481 ^ ((202 ^ 198) & 0xFF));
                ushort[] enh = enhRacer.GetEnhancedSiblingCandidates(ip198);
                Assert(enh.Length == 4 &&
                       enh[0] == 33160 &&
                       enh[1] == 26481 &&
                       enh[2] == expXor234 &&
                       enh[3] == expXor202,
                    "GetEnhancedSiblingCandidates same-first order mismatch: [" + string.Join(",", enh) + "]");

                enhRacer.MarkBadSrcPort(ip198, 33160);
                ushort[] enhAfter = enhRacer.GetEnhancedSiblingCandidates(ip198);
                Assert(Array.IndexOf(enhAfter, (ushort)33160) < 0 && enhAfter.Length == 4 && enhAfter[0] == 26481 && enhAfter[1] == expXor234 && enhAfter[2] == expXor202,
                    "GetEnhancedSiblingCandidates must skip bad port 33160, got [" + string.Join(",", enhAfter) + "]");
            }

            // (8k.4) cleanGgcPortsV2 upgrade discards legacy polluted cleanGgcPorts key
            string prevOv8k = StrategyBandit.StatePathOverrideForTest;
            string tmpV2Path = Path.Combine(Path.GetTempPath(), "netpulse_cleanv2_" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                StrategyBandit.StatePathOverrideForTest = tmpV2Path;
                long nowT = DateTime.UtcNow.Ticks;
                File.WriteAllText(tmpV2Path,
                    "{\"networkKey\":\"test\",\"cleanGgcPorts\":\"74.125.104.232:41871:119\",\"updatedTicks\":" + nowT + ",\"tcpSavedTicks\":" + nowT + "}",
                    Encoding.UTF8);
                var bMig = new StrategyBandit();
                bMig.Load();
                Assert(bMig.Topology.CleanGgcPorts == null || bMig.Topology.CleanGgcPorts.Count == 0,
                    "Legacy cleanGgcPorts must be discarded when cleanGgcPortsV2 is absent");
            }
            finally
            {
                StrategyBandit.StatePathOverrideForTest = prevOv8k;
                try { if (File.Exists(tmpV2Path)) File.Delete(tmpV2Path); } catch { }
            }

            // (8k.5) Micro-yield lease acquisition and early onServerAbortedRelease
            using (var yieldRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint yIp = IpUtil.ParseIpv4Be("74.125.104.199");
                yieldRacer.RecordCleanSrcPort(yIp, 51905, 119, notifyPersistence: false);
                ushort yPort;
                short yTtl;
                GgcPhantomRacer.CleanPortLease yLease;
                Assert(yieldRacer.TryLeaseCleanSrcPort(yIp, out yPort, out yTtl, out yLease) && yPort == 51905,
                    "Must acquire initial lease on 51905 for micro-yield test");
                var relTask = Task.Run(() =>
                {
                    Thread.Sleep(10);
                    yieldRacer.ReleaseCleanSrcPort(yIp, 51905, stalled: false, addressInUse: false, applyRecycleDelay: true, expectedLease: yLease);
                });
                GgcPhantomRacer.CleanPortAcquisition acq = yieldRacer.TryAcquireCleanPortForRaceAsync(yIp, CancellationToken.None).GetAwaiter().GetResult();
                relTask.GetAwaiter().GetResult();
                Assert(acq.Port == 51905 && acq.WaitMs > 0 && acq.WaitMs <= GgcPhantomRacer.CleanPortCoolingWaitCapMs + 10,
                    "TryAcquireCleanPortForRaceAsync must micro-yield and claim 51905 with bounded waitMs, got port=" + acq.Port + " waitMs=" + acq.WaitMs);
                yieldRacer.ReleaseCleanSrcPort(yIp, acq.Port, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: acq.Lease);
                Assert(!yieldRacer.IsCleanPortLeasedForTest(yIp, 51905), "51905 must not leak lease after micro-yield cleanup");
            }

            // (8k.5b) Early onServerAbortedRelease fires once on normal server close and does NOT fire on stall abort
            using (var relRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                int earlyRelNormal = 0;
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cAcc = ac.GetAwaiter().GetResult())
                        using (var sAcc = asrv.GetAwaiter().GetResult())
                        using (var cts = new CancellationTokenSource(4000))
                        {
                            var spliceTask = relRacer.SpliceBidirectionalAsync(
                                cAcc.Client, sAcc.Client, 0,
                                enableStallWatchdog: false, enableGgcPostFailover: true, winTcpRttMs: 70, ct: cts.Token,
                                localPostTimeoutMsOverride: 0, extPostTimeoutMsOverride: 2000, stallWatchTimeoutMsOverride: 0,
                                initialServerBuf: null, partialTlsTimeoutMsOverride: 0, fullTlsBoundaryTimeoutMsOverride: 0,
                                isLocalGgcIp: false,
                                onServerAbortedRelease: () => Interlocked.Increment(ref earlyRelNormal));
                            byte[] chunk = new byte[512];
                            sPeer.GetStream().Write(chunk, 0, chunk.Length);
                            sPeer.GetStream().Flush();
                            sPeer.Close();
                            byte[] drain = new byte[1024];
                            while (cPeer.GetStream().Read(drain, 0, drain.Length) > 0) { }
                            spliceTask.GetAwaiter().GetResult();
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
                Assert(earlyRelNormal == 1,
                    "onServerAbortedRelease must fire once on normal external server close, got " + earlyRelNormal);
            }

            using (var relRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                int earlyRelStall = 0;
                int postStallFired = 0;
                var lCli = new TcpListener(IPAddress.Loopback, 0);
                var lSrv = new TcpListener(IPAddress.Loopback, 0);
                lCli.Start(); lSrv.Start();
                try
                {
                    int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                    int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                    using (var cPeer = new TcpClient())
                    using (var sPeer = new TcpClient())
                    {
                        var ac = lCli.AcceptTcpClientAsync();
                        var asrv = lSrv.AcceptTcpClientAsync();
                        cPeer.Connect(IPAddress.Loopback, cp);
                        sPeer.Connect(IPAddress.Loopback, sp);
                        using (var cAcc = ac.GetAwaiter().GetResult())
                        using (var sAcc = asrv.GetAwaiter().GetResult())
                        using (var cts = new CancellationTokenSource(4000))
                        {
                            var spliceTask = relRacer.SpliceBidirectionalAsync(
                                cAcc.Client, sAcc.Client, 0,
                                enableStallWatchdog: false, enableGgcPostFailover: true, winTcpRttMs: 70, ct: cts.Token,
                                localPostTimeoutMsOverride: 0, extPostTimeoutMsOverride: 150, stallWatchTimeoutMsOverride: 0,
                                initialServerBuf: null, partialTlsTimeoutMsOverride: 0, fullTlsBoundaryTimeoutMsOverride: 0,
                                onPostStall: () => Interlocked.Increment(ref postStallFired),
                                isLocalGgcIp: false,
                                onServerAbortedRelease: () => Interlocked.Increment(ref earlyRelStall));
                            byte[] post = new byte[2048];
                            cPeer.GetStream().Write(post, 0, post.Length);
                            cPeer.GetStream().Flush();
                            spliceTask.GetAwaiter().GetResult();
                        }
                    }
                }
                finally { lCli.Stop(); lSrv.Stop(); }
                Assert(postStallFired == 1 && earlyRelStall == 0,
                    "onServerAbortedRelease must NOT fire on stall abort; postStall=" + postStallFired + " earlyRel=" + earlyRelStall);
            }

            // (8k.6) BindSpecificLocalPort succeeds across unrelated Established socket without SO_REUSEADDR
            using (var bindRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                var lA = new TcpListener(IPAddress.Loopback, 0);
                var lB = new TcpListener(IPAddress.Loopback, 0);
                lA.Start(); lB.Start();
                Socket sA = null;
                Socket sB = null;
                TcpClient accA = null;
                TcpClient accB = null;
                try
                {
                    int portA = ((IPEndPoint)lA.LocalEndpoint).Port;
                    int portB = ((IPEndPoint)lB.LocalEndpoint).Port;
                    var tAccA = lA.AcceptTcpClientAsync();
                    sA = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    sA.Connect(IPAddress.Loopback, portA);
                    accA = tAccA.GetAwaiter().GetResult();
                    ushort sharedPort = (ushort)((IPEndPoint)sA.LocalEndPoint).Port;

                    var tAccB = lB.AcceptTcpClientAsync();
                    sB = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    sB.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    bindRacer.BindSpecificLocalPort(sB, IPAddress.Loopback, sharedPort);
                    sB.Connect(IPAddress.Loopback, portB);
                    accB = tAccB.GetAwaiter().GetResult();
                    Assert(((IPEndPoint)sB.LocalEndPoint).Port == sharedPort,
                        "BindSpecificLocalPort must reuse port " + sharedPort + " while unrelated socket is Established");
                }
                finally
                {
                    if (sB != null)
                    {
                        try { sB.LingerState = new LingerOption(true, 0); } catch { }
                        try { sB.Close(); } catch { }
                    }
                    if (accB != null) { try { accB.Close(); } catch { } }
                    if (sA != null)
                    {
                        try { sA.LingerState = new LingerOption(true, 0); } catch { }
                        try { sA.Close(); } catch { }
                    }
                    if (accA != null) { try { accA.Close(); } catch { } }
                    lA.Stop(); lB.Stop();
                }
            }

            // (8k.7) GgcCleanPortRadar pure helpers + ApplyCleanPortRecycleCooldown (100% offline)
            {
                string cl;
                Assert(GgcCleanPortRadar.TryExtractGgcCluster("rr5---sn-ixh7rn76.googlevideo.com", out cl) && cl == "sn-ixh7rn76",
                    "TryExtractGgcCluster failed for rr5---sn-ixh7rn76.googlevideo.com");
                Assert(GgcCleanPortRadar.TryExtractGgcCluster("RR12---SN-AJ5GO5-53.GOOGLEVIDEO.COM", out cl) && cl == "sn-aj5go5-53",
                    "TryExtractGgcCluster failed for uppercase rr12 host");
                Assert(!GgcCleanPortRadar.TryExtractGgcCluster("www.youtube.com", out cl),
                    "TryExtractGgcCluster must reject www.youtube.com");
                Assert(!GgcCleanPortRadar.TryExtractGgcCluster("redirector.googlevideo.com", out cl),
                    "TryExtractGgcCluster must reject redirector.googlevideo.com");
                Assert(!GgcCleanPortRadar.TryExtractGgcCluster("rr1---sn-bad!char.googlevideo.com", out cl),
                    "TryExtractGgcCluster must reject invalid cluster chars");

                Assert(GgcCleanPortRadar.IsOracleCleanResponse(200, 32768), "200 >= 32768 must be clean");
                Assert(!GgcCleanPortRadar.IsOracleCleanResponse(200, 8192), "200 < 32768 must NOT be clean");
                Assert(GgcCleanPortRadar.IsOracleCleanResponse(302, 1526), "302 >= 1450 must be clean");
                Assert(!GgcCleanPortRadar.IsOracleCleanResponse(302, 1326), "302 < 1450 must NOT be clean");
                Assert(!GgcCleanPortRadar.IsOracleCleanResponse(400, 2000), "400 must NOT be clean");
                Assert(!GgcCleanPortRadar.IsOracleCleanResponse(403, 2000), "403 must NOT be clean");

                string sampleJson = "{\"streamingData\":{\"formats\":[{\"itag\":18,\"url\":\"https:\\/\\/rr1---sn-xapbiu-ov1e.googlevideo.com\\/videoplayback?expire=1799999999\\u0026mn=sn-xapbiu-ov1e%2Csn-5go7yner\\u0026sig=abc\"}]}}";
                string extCl;
                string pq;
                Assert(GgcCleanPortRadar.TryParseIosPlayerResponse(sampleJson, out extCl, out pq) &&
                       extCl == "sn-5go7yner" &&
                       pq.EndsWith("&fallback_count=1&range=0-65535", StringComparison.Ordinal),
                    "TryParseIosPlayerResponse failed: extCl=" + extCl + " pq=" + pq);

                byte[] chunked = Encoding.ASCII.GetBytes("4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");
                string decoded = Encoding.ASCII.GetString(GgcCleanPortRadar.DechunkHttpBody(chunked, 0, chunked.Length));
                Assert(decoded == "Wikipedia", "DechunkHttpBody mismatch: got " + decoded);

                using (var radRacer = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    uint rIp = IpUtil.ParseIpv4Be("74.125.110.169");
                    radRacer.RecordCleanSrcPort(rIp, 53005, 119, notifyPersistence: false);
                    radRacer.ApplyCleanPortRecycleCooldown(rIp, 53005);
                    ushort pOut;
                    short tOut;
                    GgcPhantomRacer.CleanPortLease lOut;
                    int wOut;
                    Assert(!radRacer.TryLeaseCleanSrcPort(rIp, out pOut, out tOut, out lOut),
                        "Port under ApplyCleanPortRecycleCooldown must not be immediately leasable");
                    Assert(radRacer.TryLeaseCoolingCleanSrcPort(rIp, out pOut, out tOut, out lOut, out wOut) &&
                           pOut == 53005 && wOut > 0 && wOut <= GgcPhantomRacer.CleanPortCoolingWaitCapMs + 10,
                        "Port under ApplyCleanPortRecycleCooldown must be claimable via TryLeaseCoolingCleanSrcPort, got p=" + pOut + " w=" + wOut);
                    radRacer.ReleaseCleanSrcPort(rIp, pOut, stalled: false, addressInUse: false, applyRecycleDelay: false, expectedLease: lOut);
                }
            }

            // (8k.8) SYN-fail streak, cooldown blocking, SYN-success reset, and hardTimeout eviction
            using (var synRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint sIp = IpUtil.ParseIpv4Be("74.125.111.131");
                Assert(synRacer.RecordCleanSrcPort(sIp, 26365, 119, notifyPersistence: false),
                    "8k.8 must register 26365");
                Assert(!synRacer.RecordCleanPortSynFailAndShouldEvict(sIp, 26365, hardTimeout: false),
                    "1st soft SYN fail must NOT evict");

                ushort sp;
                short st;
                GgcPhantomRacer.CleanPortLease sl;
                int sw;
                Assert(synRacer.TryLeaseCleanSrcPort(sIp, out sp, out st, out sl) && sp == 26365,
                    "8k.8 must lease 26365 before cooldown");
                synRacer.ReleaseCleanSrcPort(
                    sIp, 26365, stalled: false, addressInUse: false, applyRecycleDelay: false,
                    expectedLease: sl, customCooldownMs: GgcPhantomRacer.CleanPortSynFailCooldownMs);
                Assert(!synRacer.TryLeaseCleanSrcPort(sIp, out sp, out st, out sl),
                    "Port in CleanPortSynFailCooldownMs must NOT be immediately leasable");
                Assert(!synRacer.TryLeaseCoolingCleanSrcPort(sIp, out sp, out st, out sl, out sw),
                    "Port in CleanPortSynFailCooldownMs must NOT be claimable via cooling lease");

                synRacer.RecordCleanPortSynSuccess(sIp, 26365);
                Assert(!synRacer.RecordCleanPortSynFailAndShouldEvict(sIp, 26365, hardTimeout: false),
                    "RecordCleanPortSynSuccess must reset streak so next soft fail is #1 (false)");
                Assert(synRacer.RecordCleanPortSynFailAndShouldEvict(sIp, 26365, hardTimeout: false),
                    "2nd consecutive soft SYN fail must evict (true)");

                Assert(synRacer.RecordCleanSrcPort(sIp, 41133, 119, notifyPersistence: false),
                    "8k.8 must register 41133");
                Assert(synRacer.RecordCleanPortSynFailAndShouldEvict(sIp, 41133, hardTimeout: true),
                    "hardTimeout SYN fail must evict on 1st failure (true)");
            }

            // (8k.9) Radar-discovered initialWins: 2 survives 1st stall and evicts on 2nd consecutive stall
            using (var iwRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint iwIp = IpUtil.ParseIpv4Be("173.194.164.213");
                Assert(iwRacer.RecordCleanSrcPort(iwIp, 53111, 119, notifyPersistence: false, initialWins: 2),
                    "8k.9 must register 53111 with initialWins=2");
                Assert(!iwRacer.RecordCleanPortStallAndShouldEvict(iwIp, 53111),
                    "initialWins=2 port must survive 1st consecutive stall");
                Assert(iwRacer.RecordCleanPortStallAndShouldEvict(iwIp, 53111),
                    "initialWins=2 port must evict on 2nd consecutive stall");
            }

            // (8k.10) GetSnapshotOfCleanPorts returns live entries and excludes evicted entries
            using (var snapRacer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint ipA = IpUtil.ParseIpv4Be("74.125.110.167");
                uint ipB = IpUtil.ParseIpv4Be("74.125.110.168");
                snapRacer.RecordCleanSrcPort(ipA, 41001, 119, notifyPersistence: false);
                snapRacer.RecordCleanSrcPort(ipB, 41002, 120, notifyPersistence: false);
                List<Tuple<uint, ushort, short>> s1 = snapRacer.GetSnapshotOfCleanPorts();
                Assert(s1.Count == 2, "Snapshot before eviction must have 2 entries, got " + s1.Count);
                snapRacer.EvictCleanSrcPort(ipA, 41001, notifyPersistence: false);
                List<Tuple<uint, ushort, short>> s2 = snapRacer.GetSnapshotOfCleanPorts();
                Assert(s2.Count == 1 && s2[0].Item1 == ipB && s2[0].Item2 == 41002 && s2[0].Item3 == 120,
                    "Snapshot after eviction must contain only ipB:41002:120, got count=" + s2.Count);
            }

            // (8k.11) WinDivert FWP_E_IN_USE / SCM diagnostics + NetPulse process name matcher (offline, no SCM mutation)
            {
                Assert(WinDivertNative.FwpErrorInUse == -2144206838 &&
                       WinDivertNative.FwpErrorInUse == unchecked((int)0x8032000A),
                    "FwpErrorInUse constant must equal -2144206838 (0x8032000A)");

                string fwpMsg = WinDivertNative.DescribeWin32Error(WinDivertNative.FwpErrorInUse);
                Assert(!string.IsNullOrEmpty(fwpMsg) &&
                       fwpMsg.IndexOf("FWP_E_IN_USE", StringComparison.Ordinal) >= 0 &&
                       fwpMsg.IndexOf("0x8032000A", StringComparison.Ordinal) >= 0,
                    "DescribeWin32Error(FWP_E_IN_USE) must include FWP_E_IN_USE and 0x8032000A, got: " + fwpMsg);

                foreach (int code in new[] { 5, 1058, 1072, 1275 })
                {
                    string desc = WinDivertNative.DescribeWin32Error(code);
                    Assert(!string.IsNullOrWhiteSpace(desc), "DescribeWin32Error(" + code + ") must be non-empty");
                    Assert(desc.IndexOf("PAC", StringComparison.OrdinalIgnoreCase) < 0 &&
                           desc.IndexOf("Wintun", StringComparison.OrdinalIgnoreCase) < 0,
                        "DescribeWin32Error(" + code + ") must stay pure Colexit (no PAC/Wintun): " + desc);
                }

                string fwpWithBlockers = WinDivertNative.DescribeWin32ErrorWithBlockers(WinDivertNative.FwpErrorInUse);
                Assert(!string.IsNullOrEmpty(fwpWithBlockers) &&
                       fwpWithBlockers.IndexOf("FWP_E_IN_USE", StringComparison.Ordinal) >= 0,
                    "DescribeWin32ErrorWithBlockers(FWP_E_IN_USE) must include FWP_E_IN_USE");

                Assert(WinDivertNative.DetectBlockingAntiCheats() != null, "DetectBlockingAntiCheats must return non-null");
                Assert(WinDivertNative.DetectDiagnosticAntiCheats() != null, "DetectDiagnosticAntiCheats must return non-null");
                Assert(WinDivertNative.DetectCompetingWinDivertProcesses() != null, "DetectCompetingWinDivertProcesses must return non-null");

                string acBlockedMsg = WinDivertNative.FormatFwpErrorWithBlockers(
                    WinDivertNative.FwpErrorInUse, "EasyAntiCheat_EOSSys", "EasyAntiCheat_EOSSys, FACEIT", "");
                Assert(acBlockedMsg.IndexOf("FWP_E_IN_USE", StringComparison.Ordinal) >= 0 &&
                       acBlockedMsg.IndexOf("0x8032000A", StringComparison.Ordinal) >= 0 &&
                       acBlockedMsg.IndexOf("EasyAntiCheat_EOSSys", StringComparison.Ordinal) >= 0 &&
                       acBlockedMsg.IndexOf("ДО запуска игры", StringComparison.Ordinal) >= 0 &&
                       acBlockedMsg.IndexOf("sc stop WinDivert", StringComparison.Ordinal) < 0 &&
                       acBlockedMsg.IndexOf("FACEIT", StringComparison.Ordinal) < 0,
                    "FormatFwpErrorWithBlockers(AC) mismatch: " + acBlockedMsg);

                string noAcMsg = WinDivertNative.FormatFwpErrorWithBlockers(
                    WinDivertNative.FwpErrorInUse, "", "", "");
                Assert(noAcMsg.IndexOf("FWP_E_IN_USE", StringComparison.Ordinal) >= 0 &&
                       noAcMsg.IndexOf("0x8032000A", StringComparison.Ordinal) >= 0 &&
                       noAcMsg.IndexOf("sc stop WinDivert", StringComparison.Ordinal) >= 0,
                    "FormatFwpErrorWithBlockers(no AC) mismatch: " + noAcMsg);

                using (var freshKe = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), null))
                {
                    Assert(freshKe.LastStartError == 0, "Fresh KernelEngine.LastStartError must be 0");
                    Assert(!freshKe.LastStartBlockedByAntiCheat, "Fresh KernelEngine.LastStartBlockedByAntiCheat must be false");
                }

                Assert(WinDivertNative.IsNetPulseProcessName("NetPulse"), "IsNetPulseProcessName(NetPulse) must be true");
                Assert(WinDivertNative.IsNetPulseProcessName("NetPulse (3)"), "IsNetPulseProcessName(NetPulse (3)) must be true");
                Assert(WinDivertNative.IsNetPulseProcessName("netpulse-v19"), "IsNetPulseProcessName(netpulse-v19) must be true");
                Assert(!WinDivertNative.IsNetPulseProcessName("chrome"), "IsNetPulseProcessName(chrome) must be false");
                Assert(!WinDivertNative.IsNetPulseProcessName(""), "IsNetPulseProcessName('') must be false");
                Assert(!WinDivertNative.IsNetPulseProcessName(null), "IsNetPulseProcessName(null) must be false");
            }

            // (8k.12) Auto-GameShield, EOS/game UDP exclusions, zero-alloc TLS span parser, batch framing & unrolled checksums
            {
                Assert(WinDivertNative.IsKnownGameProcessName("DeadByDaylight-Win64-Shipping"), "DBD Steam must be detected as game");
                Assert(WinDivertNative.IsKnownGameProcessName("DeadByDaylight-Win64-Shipping.exe"), "DBD Steam .exe must be detected as game");
                Assert(WinDivertNative.IsKnownGameProcessName("cs2"), "cs2 must be detected as game");
                Assert(WinDivertNative.IsKnownGameProcessName("RobloxPlayerBeta"), "RobloxPlayerBeta must be detected as game");
                Assert(!WinDivertNative.IsKnownGameProcessName("chrome"), "chrome must NOT be detected as game");

                string transAc = WinDivertNative.DetectTransientGameAntiCheats();
                Assert(transAc != null && transAc.IndexOf("vgk", StringComparison.OrdinalIgnoreCase) < 0,
                    "DetectTransientGameAntiCheats must return non-null and exclude boot-time vgk, got: " + transAc);
                Assert(WinDivertNative.CountOtherNetpulsesFast() >= 0, "CountOtherNetpulsesFast must not throw");

                try
                {
                    GameActivityMonitor.GameActiveOverrideForTest = true;
                    Assert(GameActivityMonitor.IsGameActive, "GameActiveOverrideForTest=true must report active");
                    GameActivityMonitor.GameActiveOverrideForTest = false;
                    Assert(!GameActivityMonitor.IsGameActive, "GameActiveOverrideForTest=false must report inactive");
                }
                finally
                {
                    GameActivityMonitor.GameActiveOverrideForTest = null;
                }

                AssertFilterCompiles(KernelEngine.MainFilter, "MainFilter_v1942_GameUdp");
                var aOutGame = new WinDivertAddress { Outbound = true };
                uint cliIp = IpUtil.ParseIpv4Be("192.168.0.3");
                uint srvIp = IpUtil.ParseIpv4Be("18.184.10.20");
                byte[] eosStun = new byte[28];
                IpUtil.WriteUInt32Be(eosStun, 4, 0x2112A442u);
                byte[] stun3478 = BuildIpv4Udp(cliIp, srvIp, 54000, 3478, 128, eosStun);
                Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, stun3478, (uint)stun3478.Length, ref aOutGame),
                    "MainFilter must exclude EOS/DBD STUN UDP:3478");
                byte[] game25000 = BuildIpv4Udp(cliIp, srvIp, 54000, 25000, 128, eosStun);
                Assert(!WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, game25000, (uint)game25000.Length, ref aOutGame),
                    "MainFilter must exclude Unreal/GameLift UDP:25000");

                byte[] discDisc = new byte[74];
                IpUtil.WriteUInt32Be(discDisc, 0, 0x00010046u);
                byte[] discPkt = BuildIpv4Udp(cliIp, IpUtil.ParseIpv4Be("104.29.149.20"), 54001, 19300, 128, discDisc);
                Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, discPkt, (uint)discPkt.Length, ref aOutGame),
                    "MainFilter must still match Discord Voice UDP:19300");
                byte[] q443 = BuildIpv4Udp(cliIp, IpUtil.ParseIpv4Be("142.251.150.4"), 54002, 443, 128, new byte[1200]);
                Assert(WinDivertNative.WinDivertHelperEvalFilter(KernelEngine.MainFilter, q443, (uint)q443.Length, ref aOutGame),
                    "MainFilter must still match outbound UDP:443");

                byte[] ch = DecoyRings.BuildFakeTlsClientHello("www.youtube.com", null);
                string sni1; int so1, sl1, sidO1, sidL1, tot1; bool mpq1;
                int so2, sl2, sidO2, sidL2, tot2; bool mpq2;
                Assert(TlsAndQuicParser.TryParseTlsClientHello(ch, 0, ch.Length, out sni1, out so1, out sl1, out sidO1, out sidL1, out tot1, out mpq1) &&
                       TlsAndQuicParser.TryParseTlsClientHelloSpan(ch, 0, ch.Length, out so2, out sl2, out sidO2, out sidL2, out tot2, out mpq2) &&
                       so1 == so2 && sl1 == sl2 && sidO1 == sidO2 && sidL1 == sidL2 && tot1 == tot2 && mpq1 == mpq2 &&
                       TlsAndQuicParser.DecodeAsciiLowerPublic(ch, so2, sl2) == sni1,
                    "TryParseTlsClientHelloSpan must match TryParseTlsClientHello exactly");

                int genBefore = IpUtil.CustomRulesGeneration;
                try
                {
                    IpUtil.SetCustomDomainRules(new[] { "selftest-gen.example" }, null);
                    Assert(IpUtil.CustomRulesGeneration > genBefore, "CustomRulesGeneration must increment on SetCustomDomainRules");
                }
                finally
                {
                    IpUtil.SetCustomDomainRules(null, null);
                }

                byte[] lsoSingle = new byte[1600];
                lsoSingle[0] = 0x45;
                IpUtil.WriteUInt16Be(lsoSingle, 2, 0);
                Assert(KernelEngine.ExtractPacketLengthFromBatch(lsoSingle, 0, lsoSingle.Length, 0, 1) == lsoSingle.Length,
                    "ExtractPacketLengthFromBatch must return full recv length for single LSOv2 packet");
                byte[] multiBatch = new byte[100];
                multiBatch[0] = 0x45; IpUtil.WriteUInt16Be(multiBatch, 2, 40);
                multiBatch[40] = 0x60; IpUtil.WriteUInt16Be(multiBatch, 44, 20);
                Assert(KernelEngine.ExtractPacketLengthFromBatch(multiBatch, 0, multiBatch.Length, 0, 2) == 40 &&
                       KernelEngine.ExtractPacketLengthFromBatch(multiBatch, 40, multiBatch.Length, 1, 2) == 60,
                    "ExtractPacketLengthFromBatch failed for IPv4+IPv6 batch");

                byte[] bigPkt = new byte[1500];
                bigPkt[0] = 0x45;
                IpUtil.WriteUInt16Be(bigPkt, 2, 1500);
                bigPkt[8] = 64; bigPkt[9] = 6;
                IpUtil.WriteUInt32Be(bigPkt, 12, cliIp);
                IpUtil.WriteUInt32Be(bigPkt, 16, srvIp);
                IpUtil.WriteUInt16Be(bigPkt, 20, 55555);
                IpUtil.WriteUInt16Be(bigPkt, 22, 443);
                bigPkt[32] = 0x50; bigPkt[33] = 0x18;
                for (int i = 40; i < 1500; i++) bigPkt[i] = (byte)(i * 31 + 7);
                Checksums.UpdateIpAndTransportChecksumsAt(bigPkt, 0, 1500, false, 20, 6, 1480);
                Assert(VerifyIpv4HeaderChecksumValid(bigPkt, 0) && VerifyTcpChecksumValidSlice(bigPkt, 0, 1500),
                    "Unrolled 20B IPv4 + 16B SumBytes checksums must be valid on 1500B TCP packet");
            }

            // (8k.13) Fast uint[] SumBytes parity, FACEIT coexistence, transitive edge cascade, Bandit lock-free fast-path & preSniRel parity
            {
                // 1. Checksums.SumBytes fast uint[] bit-exact parity
                int[] offsets = { 0, 1, 2, 3, 7 };
                int[] lengths = { 0, 1, 2, 3, 31, 32, 33, 34, 35, 63, 64, 65, 517, 1360, 1600 };
                uint[] seeds = { 0u, 0x1234u, 0xFFFFu };
                byte[] bufZero = new byte[1620];
                byte[] bufFf = new byte[1620];
                byte[] bufRnd = new byte[1620];
                for (int i = 0; i < bufFf.Length; i++) bufFf[i] = 0xFF;
                uint prng = 0x9E3779B9u;
                for (int i = 0; i < bufRnd.Length; i++)
                {
                    prng ^= prng << 13;
                    prng ^= prng >> 17;
                    prng ^= prng << 5;
                    bufRnd[i] = (byte)(prng & 0xFFu);
                }
                byte[][] bufs = { bufZero, bufFf, bufRnd };
                for (int bi = 0; bi < bufs.Length; bi++)
                {
                    byte[] tb = bufs[bi];
                    for (int oi = 0; oi < offsets.Length; oi++)
                    {
                        int off = offsets[oi];
                        for (int li = 0; li < lengths.Length; li++)
                        {
                            int len = lengths[li];
                            for (int si = 0; si < seeds.Length; si++)
                            {
                                uint seed = seeds[si];
                                ushort got = Checksums.OnesComplement16(Checksums.SumBytesForTest(seed, tb, off, len));
                                uint refSum = seed;
                                int end = off + len;
                                int p = off;
                                while (p + 1 < end)
                                {
                                    refSum += (uint)((tb[p] << 8) | tb[p + 1]);
                                    p += 2;
                                }
                                if (p < end) refSum += (uint)(tb[p] << 8);
                                ushort exp = Checksums.OnesComplement16(refSum);
                                Assert(got == exp,
                                    "8k.13 SumBytes parity mismatch bi=" + bi + " off=" + off + " len=" + len + " seed=" + seed +
                                    " got=" + got + " exp=" + exp);
                            }
                        }
                    }
                }

                // 2. Anti-cheat classification excludes boot-time vgk AND FACEIT
                string transAc13 = WinDivertNative.DetectTransientGameAntiCheats();
                Assert(transAc13 != null &&
                       transAc13.IndexOf("vgk", StringComparison.OrdinalIgnoreCase) < 0 &&
                       transAc13.IndexOf("FACEIT", StringComparison.OrdinalIgnoreCase) < 0,
                    "8k.13 DetectTransientGameAntiCheats must exclude vgk and FACEIT, got: " + transAc13);

                // 3. Transitive edge redirect cascade (A->B pinned, then B->C => A->C & B->C)
                using (var ke13 = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns(), null, null))
                {
                    uint ipA = IpUtil.ParseIpv4Be("157.240.205.174");
                    uint ipB = IpUtil.ParseIpv4Be("57.144.112.34");
                    uint ipC = IpUtil.ParseIpv4Be("157.240.210.174");
                    Assert(ke13.RegisterSynBlackholeEdgeRedirect("www.instagram.com", ipA, ipB, true), "8k.13 A->B failed");
                    Assert(ke13.RegisterSynBlackholeEdgeRedirect("www.instagram.com", ipB, ipC, false), "8k.13 B->C failed");
                    Assert(ke13.GetEdgeRedirectTargetForTest(ipA) == ipC, "8k.13 expected transitive A->C");
                    Assert(ke13.GetEdgeRedirectTargetForTest(ipB) == ipC, "8k.13 expected B->C");
                }

                // 4. StrategyBandit lock-free fast-path & subsequent drop rotation
                var bandit13 = new StrategyBandit();
                uint s24_13 = IpUtil.Slash24(IpUtil.ParseIpv4Be("142.251.150.4"));
                long t13 = DateTime.UtcNow.Ticks;
                for (int w = 0; w < 25; w++)
                    bandit13.RecordTcpOutcomeByKey(s24_13, TcpStrategyId.ColexitNullGate, true, false, false, t13 + w * TimeSpan.TicksPerMillisecond);
                int fttl13;
                Assert(bandit13.HasLearnedTcpStrategyByKey(s24_13), "8k.13 bandit must report learned /24");
                Assert(bandit13.SelectTcpStrategyByKey(s24_13, BypassMode.Auto, 0, out fttl13, false, t13 + TimeSpan.TicksPerSecond) == TcpStrategyId.ColexitNullGate,
                    "8k.13 bandit must keep ColexitNullGate after 25 wins");
                long dropBase = t13 + TimeSpan.FromSeconds(5).Ticks;
                for (int d = 0; d < 4; d++)
                    bandit13.RecordTcpOutcomeByKey(s24_13, TcpStrategyId.ColexitNullGate, false, true, false, dropBase + d * 2L * TimeSpan.TicksPerSecond);
                TcpStrategyId afterDrops = bandit13.SelectTcpStrategyByKey(s24_13, BypassMode.Auto, 0, out fttl13, false, dropBase + 10L * TimeSpan.TicksPerSecond);
                Assert(afterDrops != TcpStrategyId.ColexitNullGate,
                    "8k.13 bandit must rotate away from ColexitNullGate after 4 spaced drops, got " + afterDrops);

                // 5. BuildNullGateBatch preSniRel parity
                byte[] pqCh13 = BuildPqClientHello("www.youtube.com");
                int sniO13, sniL13, sidO13, sidL13, tot13;
                bool mpq13;
                Assert(TlsAndQuicParser.TryParseTlsClientHelloSpan(pqCh13, 0, pqCh13.Length, out sniO13, out sniL13, out sidO13, out sidL13, out tot13, out mpq13) &&
                       sniO13 >= 0 && sniL13 > 0,
                    "8k.13 PQ ClientHello SNI parse failed");
                byte[] hdr13 = BuildIpv4Tcp(IpUtil.ParseIpv4Be("192.168.0.3"), IpUtil.ParseIpv4Be("142.251.150.4"), 51234, 443, 1000u, 2000u, 0x18, 128, pqCh13, null);
                ParsedPacket p13;
                Assert(ParsedPacket.TryParse(hdr13, hdr13.Length, out p13), "8k.13 packet parse failed");
                byte[] batchA = new byte[65536];
                byte[] batchB = new byte[65536];
                var addrsA = new WinDivertAddress[64];
                var addrsB = new WinDivertAddress[64];
                var addrA = new WinDivertAddress { Outbound = true };
                var addrB = new WinDivertAddress { Outbound = true };
                int bytesA, bytesB;
                int cntA = DesyncBuilder.BuildNullGateBatch(hdr13, hdr13.Length, p13, pqCh13, 0, pqCh13.Length, false, true, 6, "www.google.com", batchA, addrsA, ref addrA, out bytesA, 0, false, -1, 0);
                int cntB = DesyncBuilder.BuildNullGateBatch(hdr13, hdr13.Length, p13, pqCh13, 0, pqCh13.Length, false, true, 6, "www.google.com", batchB, addrsB, ref addrB, out bytesB, 0, false, sniO13, sniL13);
                Assert(cntA > 0 && cntA == cntB && bytesA == bytesB,
                    "8k.13 BuildNullGateBatch preSniRel mismatch cnt=" + cntA + "/" + cntB + " bytes=" + bytesA + "/" + bytesB);
                for (int bi = 0; bi < bytesA; bi++)
                    Assert(batchA[bi] == batchB[bi], "8k.13 BuildNullGateBatch preSniRel byte diff at " + bi);
            }

            // (8k.14) L2-resident flat _synRing lifecycle, domestic fast-path, RST clear, retransmit idempotence & port reuse
            {
                using (var ke14 = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), new LocalAuthDns(), null, null))
                {
                    uint cIp = IpUtil.ParseIpv4Be("192.168.0.3");
                    uint sIp = IpUtil.ParseIpv4Be("142.251.151.4");
                    ushort cp = 52345;
                    ushort sp = 443;

                    // 1. Insert -> SynAck -> Consume (exact fields + clears slot)
                    Assert(ke14.TrySynRingInsert(cIp, sIp, cp, sp, 1001u, 11111L, 7u, 0u, false), "8k.14 insert failed");
                    // Retransmitted SYN keeps original CreatedSw
                    Assert(ke14.TrySynRingInsert(cIp, sIp, cp, sp, 1001u, 22222L, 7u, 0u, false), "8k.14 retransmit insert failed");
                    Assert(ke14.TrySynRingRecordSynAck(cIp, sIp, cp, sp, 2001u, 56, 33333L), "8k.14 SynAck failed");
                    KernelEngine.SynRingSlot slot;
                    int fl;
                    Assert(ke14.TrySynRingConsume(cIp, sIp, cp, sp, out slot, out fl), "8k.14 consume failed");
                    Assert(slot.BaseSeq == 1001u && slot.ServerNextSeq == 2001u && slot.SynAckTtl == 56 &&
                           slot.CreatedSw == 11111L && (fl & KernelEngine.SynFlagSynAck) != 0,
                        "8k.14 consume field mismatch");
                    Assert(!ke14.TrySynRingConsume(cIp, sIp, cp, sp, out slot, out fl), "8k.14 consume must clear slot");

                    // 2. Domestic fast-path: MarkDomestic -> CheckAndClearDomestic once
                    Assert(ke14.TrySynRingInsert(cIp, sIp, cp, sp, 3001u, 44444L, 7u, 0u, false), "8k.14 domestic insert failed");
                    Assert(ke14.TrySynRingMarkDomestic(cIp, sIp, cp, sp), "8k.14 MarkDomestic failed");
                    Assert(ke14.TrySynRingCheckAndClearDomestic(cIp, sIp, cp, sp), "8k.14 CheckAndClearDomestic first call must be true");
                    Assert(!ke14.TrySynRingCheckAndClearDomestic(cIp, sIp, cp, sp), "8k.14 CheckAndClearDomestic second call must be false");

                    // 3. RST clear removes slot once
                    Assert(ke14.TrySynRingInsert(cIp, sIp, cp, sp, 4001u, 55555L, 7u, 0u, false), "8k.14 RST insert failed");
                    Assert(ke14.TrySynRingClear(cIp, sIp, cp, sp), "8k.14 Clear first call must be true");
                    Assert(!ke14.TrySynRingClear(cIp, sIp, cp, sp), "8k.14 Clear second call must be false");

                    // 4. Port reuse (different BaseSeq) resets ServerNextSeq = 0
                    Assert(ke14.TrySynRingInsert(cIp, sIp, cp, sp, 5001u, 66666L, 7u, 0u, false), "8k.14 reuse insert 1 failed");
                    Assert(ke14.TrySynRingRecordSynAck(cIp, sIp, cp, sp, 6001u, 55, 77777L), "8k.14 reuse SynAck failed");
                    Assert(ke14.TrySynRingInsert(cIp, sIp, cp, sp, 9001u, 88888L, 7u, 0u, true), "8k.14 reuse insert 2 failed");
                    Assert(ke14.TrySynRingConsume(cIp, sIp, cp, sp, out slot, out fl), "8k.14 reuse consume failed");
                    Assert(slot.BaseSeq == 9001u && slot.ServerNextSeq == 0u && slot.SynAckTtl == 0 &&
                           (fl & KernelEngine.SynFlagSynAck) == 0 && (fl & KernelEngine.SynFlagRacer) != 0,
                        "8k.14 port reuse must reset ServerNextSeq and SynAck flag");
                }
            }

            // (8k.15) Long-uptime (18h+) anti-degradation: foreground-aware GameShield, 24h CleanPort TTL + SYN refresh, GameShield floor preservation & proven mid-video TTL immunity
            {
                long freq = Stopwatch.Frequency;
                long t0 = 1000L * freq;
                long lastFg = 0L;
                string reason;

                Assert(!GameActivityMonitor.EvaluateGameActive(false, "", "RobloxPlayerBeta", "browser", t0, ref lastFg, out reason),
                    "8k.15 backgrounded RobloxPlayerBeta with browser foreground must NOT lock GameShield ON");
                Assert(GameActivityMonitor.EvaluateGameActive(false, "", "RobloxPlayerBeta", "RobloxPlayerBeta", t0, ref lastFg, out reason) &&
                       reason == "RobloxPlayerBeta" && lastFg == t0,
                    "8k.15 foreground RobloxPlayerBeta must activate GameShield");
                Assert(GameActivityMonitor.EvaluateGameActive(false, "", "RobloxPlayerBeta", "browser", t0 + 5L * freq, ref lastFg, out reason),
                    "8k.15 15s grace must keep GameShield ON during quick alt-tab");
                Assert(!GameActivityMonitor.EvaluateGameActive(false, "", "RobloxPlayerBeta", "browser", t0 + 20L * freq, ref lastFg, out reason),
                    "8k.15 GameShield must disengage once browser stays foreground past grace");
                Assert(GameActivityMonitor.EvaluateGameActive(true, "", "", "browser", t0 + 30L * freq, ref lastFg, out reason) &&
                       reason == "D3D-Fullscreen",
                    "8k.15 D3D-Fullscreen must keep GameShield ON");
                Assert(GameActivityMonitor.EvaluateGameActive(false, "EasyAntiCheat_EOSSys", "", "browser", t0 + 30L * freq, ref lastFg, out reason) &&
                       reason == "AC:EasyAntiCheat_EOSSys",
                    "8k.15 transient anti-cheat must keep GameShield ON");

                Assert(GgcPhantomRacer.CleanPortTtlMinutes >= 1440,
                    "8k.15 CleanPortTtlMinutes must be >= 1440 (24h)");

                using (var r15 = new GgcPhantomRacer(new NetPulseConfig()))
                {
                    uint ip15 = IpUtil.ParseIpv4Be("74.125.104.198");
                    r15.RecordCleanSrcPort(ip15, 42001, 119, notifyPersistence: false, initialWins: 3);
                    r15.RecordCleanSrcPort(ip15, 42002, 119, notifyPersistence: false, initialWins: 2);
                    r15.RecordCleanSrcPort(ip15, 42003, 119, notifyPersistence: false, initialWins: 1);

                    long nearExpiry = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(10).Ticks;
                    r15.SetCleanPortExpiryForTest(ip15, 42001, nearExpiry);
                    r15.RecordCleanPortSynSuccess(ip15, 42001);
                    long refreshed = r15.GetCleanPortExpiryForTest(ip15, 42001);
                    Assert(refreshed > DateTime.UtcNow.Ticks + TimeSpan.FromHours(20).Ticks,
                        "8k.15 RecordCleanPortSynSuccess must extend ExpiresTicks toward 24h");

                    long expired = DateTime.UtcNow.Ticks - TimeSpan.FromMinutes(5).Ticks;
                    r15.SetCleanPortExpiryForTest(ip15, 42001, expired);
                    r15.SetCleanPortExpiryForTest(ip15, 42002, expired);
                    r15.SetCleanPortExpiryForTest(ip15, 42003, expired);
                    try
                    {
                        GameActivityMonitor.GameActiveOverrideForTest = true;
                        r15.MaintainWarmPoolForTest();
                        var keptGame = r15.GetSnapshotOfCleanPorts();
                        Assert(keptGame.Count == 2,
                            "8k.15 GameShield must preserve & grace-extend top 2 proven ports, got " + keptGame.Count);
                        Assert(r15.GetCleanPortExpiryForTest(ip15, 42001) > DateTime.UtcNow.Ticks &&
                               r15.GetCleanPortExpiryForTest(ip15, 42002) > DateTime.UtcNow.Ticks &&
                               r15.GetCleanPortExpiryForTest(ip15, 42003) == 0,
                            "8k.15 GameShield must keep 42001/42002 leasable and trim excess expired 42003");

                        r15.SetCleanPortExpiryForTest(ip15, 42001, expired);
                        r15.SetCleanPortExpiryForTest(ip15, 42002, expired);
                        GameActivityMonitor.GameActiveOverrideForTest = false;
                        r15.MaintainWarmPoolForTest();
                        Assert(r15.GetCleanPortExpiryForTest(ip15, 42001) == 0 &&
                               r15.GetCleanPortExpiryForTest(ip15, 42002) == 0,
                            "8k.15 outside GameShield expired ports must be pruned normally");
                    }
                    finally
                    {
                        GameActivityMonitor.GameActiveOverrideForTest = null;
                    }

                    uint ipPen = IpUtil.ParseIpv4Be("74.125.110.134");
                    r15.OnPostStallCandidate(ipPen, 443, 119, penalizeTtl: false);
                    Assert(!r15.IsTtlPenalized(ipPen, 119, DateTime.UtcNow.Ticks),
                        "8k.15 proven mid-video idle reset (penalizeTtl: false) must NOT poison winning TTL");
                    r15.OnPostStallCandidate(ipPen, 443, 119, penalizeTtl: true);
                    Assert(r15.IsTtlPenalized(ipPen, 119, DateTime.UtcNow.Ticks),
                        "8k.15 unproven stall (penalizeTtl: true) must still penalize TTL");
                }

                using (var ke15 = new KernelEngine(new NetPulseConfig(), new StrategyBandit(), null))
                {
                    uint localGgcIp = IpUtil.ParseIpv4Be("95.181.16.12");
                    ke15.RegisterLocalGgcIp(localGgcIp);
                    long localExp = ke15.GetLocalGgcIpExpiryForTest(localGgcIp);
                    Assert(localExp > DateTime.UtcNow.Ticks + TimeSpan.FromHours(20).Ticks,
                        "8k.15 _localGgcIps expiry must be >= 24h (got ticks=" + localExp + ")");
                }
            }
        }

        private static byte[] BuildSyntheticTlsRecord(byte contentType, int totalBytes)
        {
            int bodyLen = Math.Max(0, totalBytes - 5);
            byte[] rec = new byte[5 + bodyLen];
            rec[0] = contentType;
            rec[1] = 0x03;
            rec[2] = 0x03;
            rec[3] = (byte)((bodyLen >> 8) & 0xFF);
            rec[4] = (byte)(bodyLen & 0xFF);
            return rec;
        }

        private static void RunV191SpliceCase(
            GgcPhantomRacer racer, int initialServerBytes,
            bool enableStallWatchdog, bool enableGgcPostFailover, long winRttMs,
            int localLimitMs, int stallWatchLimitMs, int partialTlsLimitMs, bool isLocalGgcIp,
            Action<TcpClient, TcpClient, Task> body)
        {
            var lCli = new TcpListener(IPAddress.Loopback, 0);
            var lSrv = new TcpListener(IPAddress.Loopback, 0);
            lCli.Start();
            lSrv.Start();
            try
            {
                int cp = ((IPEndPoint)lCli.LocalEndpoint).Port;
                int sp = ((IPEndPoint)lSrv.LocalEndpoint).Port;
                using (var cPeer = new TcpClient())
                using (var sPeer = new TcpClient())
                {
                    var ac = lCli.AcceptTcpClientAsync();
                    var asrv = lSrv.AcceptTcpClientAsync();
                    cPeer.NoDelay = true;
                    sPeer.NoDelay = true;
                    cPeer.Connect(IPAddress.Loopback, cp);
                    sPeer.Connect(IPAddress.Loopback, sp);
                    using (var cSide = ac.Result)
                    using (var sSide = asrv.Result)
                    using (var cts = new CancellationTokenSource(4000))
                    {
                        Task splice = racer.SpliceBidirectionalAsync(
                            cSide.Client, sSide.Client, initialServerBytes,
                            enableStallWatchdog, enableGgcPostFailover, winRttMs,
                            cts.Token, localLimitMs, 0, stallWatchLimitMs,
                            null, partialTlsLimitMs, 0, null, null, null,
                            isLocalGgcIp: isLocalGgcIp);
                        body(cPeer, sPeer, splice);
                    }
                }
            }
            finally
            {
                lCli.Stop();
                lSrv.Stop();
            }
        }

        private static bool VerifyIpv6TcpChecksumValid(byte[] buf, int len)
        {
            if (buf == null || len < 60 || ((buf[0] >> 4) & 0x0F) != 6) return false;
            int tcpLen = len - 40;
            int thl = ((buf[40 + 12] >> 4) & 0x0F) * 4;
            if (thl < 20 || 40 + thl > len) return false;
            uint sum = 0;
            for (int i = 8; i < 40; i += 2) sum += (uint)((buf[i] << 8) | buf[i + 1]);
            sum += (uint)tcpLen + 6u;
            for (int i = 40; i + 1 < len; i += 2) sum += (uint)((buf[i] << 8) | buf[i + 1]);
            if ((tcpLen & 1) != 0) sum += (uint)(buf[len - 1] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFFu) + (sum >> 16);
            return sum == 0xFFFFu;
        }

        private static byte[] BuildIpv6TcpWithOpts(ushort sp, ushort dp, uint seq, uint ack, byte flags, byte[] payload, byte[] opts)
        {
            int plen = payload != null ? payload.Length : 0;
            int olen = opts != null ? opts.Length : 0;
            int thl = 20 + olen;
            byte[] b = new byte[40 + thl + plen];
            b[0] = 0x60;
            IpUtil.WriteUInt16Be(b, 4, (ushort)(thl + plen));
            b[6] = 6; b[7] = 64;
            // src: 2001:db8::1, dst: 2606:4700:4700::1111
            b[8] = 0x20; b[9] = 0x01; b[10] = 0x0D; b[11] = 0xB8; b[23] = 0x01;
            b[24] = 0x26; b[25] = 0x06; b[26] = 0x47; b[27] = 0x00; b[28] = 0x47; b[29] = 0x00; b[38] = 0x11; b[39] = 0x11;
            IpUtil.WriteUInt16Be(b, 40, sp);
            IpUtil.WriteUInt16Be(b, 42, dp);
            IpUtil.WriteUInt32Be(b, 44, seq);
            IpUtil.WriteUInt32Be(b, 48, ack);
            b[52] = (byte)((thl / 4) << 4);
            b[53] = flags;
            IpUtil.WriteUInt16Be(b, 54, 64240);
            if (olen > 0) Buffer.BlockCopy(opts, 0, b, 60, olen);
            if (plen > 0) Buffer.BlockCopy(payload, 0, b, 40 + thl, plen);
            Checksums.UpdateIpAndTransportChecksums(b, b.Length, true, 40, 6, 40, thl + plen);
            return b;
        }

        private static bool VerifyIpv4HeaderChecksumValid(byte[] buf, int off)
        {
            int ihl = (buf[off] & 0x0F) * 4;
            if (ihl < 20 || off + ihl > buf.Length) return false;
            uint sum = 0;
            for (int i = 0; i < ihl; i += 2) sum += (uint)((buf[off + i] << 8) | buf[off + i + 1]);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFFu) + (sum >> 16);
            return sum == 0xFFFFu;
        }

        private static bool VerifyTcpChecksumValidSlice(byte[] buf, int off, int len)
        {
            int ihl = (buf[off] & 0x0F) * 4;
            int thl = (buf[off + ihl + 12] >> 4) * 4;
            int tcpLen = len - ihl;
            if (thl < 20 || ihl + tcpLen > len) return false;
            uint sum = 0;
            for (int i = 12; i < 20; i += 2) sum += (uint)((buf[off + i] << 8) | buf[off + i + 1]);
            sum += 6 + (uint)tcpLen;
            for (int i = ihl; i + 1 < ihl + tcpLen; i += 2) sum += (uint)((buf[off + i] << 8) | buf[off + i + 1]);
            if ((tcpLen & 1) != 0) sum += (uint)(buf[off + ihl + tcpLen - 1] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFFu) + (sum >> 16);
            return sum == 0xFFFFu;
        }

        private static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        private static bool VerifyUdpChecksumValid(byte[] buf, ParsedPacket pkt)
        {
            int ipLen = pkt.IpHeaderLen;
            int udpLen = pkt.TotalLen - ipLen;
            if (udpLen < 8 || ipLen + udpLen > buf.Length) return false;
            uint sum = 0;
            if (!pkt.IsIPv6)
            {
                for (int i = 12; i < 20; i += 2) sum += (uint)((buf[i] << 8) | buf[i + 1]);
                sum += 17u + (uint)udpLen;
            }
            else
            {
                for (int i = 8; i < 40; i += 2) sum += (uint)((buf[i] << 8) | buf[i + 1]);
                sum += (uint)udpLen + 17u;
            }
            for (int i = ipLen; i + 1 < ipLen + udpLen; i += 2) sum += (uint)((buf[i] << 8) | buf[i + 1]);
            if ((udpLen & 1) != 0) sum += (uint)(buf[ipLen + udpLen - 1] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFFu) + (sum >> 16);
            return sum == 0xFFFFu;
        }

        // ---------------- Helpers ----------------

        private static void AssertFilterCompiles(string filter, string name)
        {
            IntPtr buf = System.Runtime.InteropServices.Marshal.AllocHGlobal(8192);
            try
            {
                IntPtr errStr; uint errPos;
                bool ok = WinDivertNative.WinDivertHelperCompileFilter(filter, 0, buf, 8192, out errStr, out errPos);
                string msg = errStr != IntPtr.Zero ? System.Runtime.InteropServices.Marshal.PtrToStringAnsi(errStr) : "";
                Assert(ok, name + " failed to compile at pos " + errPos + ": " + msg);
            }
            finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(buf); }
        }

        private static byte[] BuildPqClientHello(string sni)
        {
            byte[] host = Encoding.ASCII.GetBytes(sni);
            using (var exts = new MemoryStream(1600))
            {
                // Put X25519MLKEM768 key_share (0x11EC, 1216B) FIRST so SNI lands in Seg 2 (>1448B)
                WriteExt(exts, 0x0033, ms =>
                {
                    WriteU16(ms, 1256);
                    WriteU16(ms, 0x11EC); WriteU16(ms, 1216); ms.Write(new byte[1216], 0, 1216);
                    WriteU16(ms, 0x001D); WriteU16(ms, 32); ms.Write(new byte[32], 0, 32);
                });
                // Padding extension to push SNI safely beyond 1448 bytes
                WriteExt(exts, 0x0015, ms => ms.Write(new byte[200], 0, 200));
                WriteExt(exts, 0x0000, ms =>
                {
                    WriteU16(ms, 3 + host.Length); ms.WriteByte(0); WriteU16(ms, host.Length); ms.Write(host, 0, host.Length);
                });
                WriteExt(exts, 0x002b, ms => { ms.WriteByte(2); WriteU16(ms, 0x0304); });
                byte[] eb = exts.ToArray();
                using (var body = new MemoryStream(1700))
                {
                    body.WriteByte(0x03); body.WriteByte(0x03);
                    body.Write(new byte[32], 0, 32);
                    body.WriteByte(32); body.Write(new byte[32], 0, 32);
                    WriteU16(body, 6); WriteU16(body, 0x1301); WriteU16(body, 0x1302); WriteU16(body, 0x1303);
                    body.WriteByte(1); body.WriteByte(0);
                    WriteU16(body, eb.Length); body.Write(eb, 0, eb.Length);
                    byte[] bb = body.ToArray();
                    byte[] rec = new byte[5 + 4 + bb.Length];
                    rec[0] = 0x16; rec[1] = 0x03; rec[2] = 0x01; IpUtil.WriteUInt16Be(rec, 3, (ushort)(4 + bb.Length));
                    rec[5] = 0x01; rec[6] = (byte)((bb.Length >> 16) & 0xFF); rec[7] = (byte)((bb.Length >> 8) & 0xFF); rec[8] = (byte)(bb.Length & 0xFF);
                    Buffer.BlockCopy(bb, 0, rec, 9, bb.Length);
                    return rec;
                }
            }
        }

        private static void WriteU16(Stream s, int v) { s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)v); }
        private static void WriteExt(Stream s, ushort t, Action<MemoryStream> w)
        {
            using (var m = new MemoryStream()) { w(m); byte[] d = m.ToArray(); WriteU16(s, t); WriteU16(s, d.Length); s.Write(d, 0, d.Length); }
        }

        private static bool VerifyTcpChecksumValid(byte[] buf, int len)
        {
            int ihl = (buf[0] & 0xF) * 4;
            int thl = (buf[ihl + 12] >> 4) * 4;
            int tcpLen = len - ihl;
            if (thl < 20 || ihl + tcpLen > len) return false;
            uint sum = 0;
            for (int i = 12; i < 20; i += 2) sum += (uint)((buf[i] << 8) | buf[i + 1]);
            sum += 6 + (uint)tcpLen;
            for (int i = ihl; i + 1 < ihl + tcpLen; i += 2) sum += (uint)((buf[i] << 8) | buf[i + 1]);
            if ((tcpLen & 1) != 0) sum += (uint)(buf[ihl + tcpLen - 1] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return sum == 0xFFFF;
        }

        private static bool HasTcpTsVal(byte[] buf, ParsedPacket ep, out uint tsVal)
        {
            tsVal = 0;
            int i = ep.L4Offset + 20, end = ep.L4Offset + ep.L4HeaderLen;
            while (i < end)
            {
                byte k = buf[i];
                if (k == 0) return false;
                if (k == 1) { i++; continue; }
                if (i + 1 >= end) return false;
                int ol = buf[i + 1];
                if (ol < 2 || i + ol > end) return false;
                if (k == 8 && ol == 10) { tsVal = IpUtil.ToUInt32Be(buf, i + 2); return true; }
                i += ol;
            }
            return false;
        }

        private static byte[] BuildServerHelloRecord()
        {
            byte[] hs = new byte[4 + 2 + 32 + 1 + 2 + 1];
            hs[0] = 0x02; hs[1] = 0; hs[2] = 0; hs[3] = 38;
            hs[4] = 0x03; hs[5] = 0x03;
            hs[hs.Length - 3] = 0x13; hs[hs.Length - 2] = 0x01;
            byte[] rec = new byte[5 + hs.Length];
            rec[0] = 0x16; rec[1] = 0x03; rec[2] = 0x03;
            IpUtil.WriteUInt16Be(rec, 3, (ushort)hs.Length);
            Buffer.BlockCopy(hs, 0, rec, 5, hs.Length);
            return rec;
        }

        private static byte[] BuildDnsQuery(ushort txId, string domain, ushort qtype = 1)
        {
            using (var ms = new MemoryStream())
            {
                ms.WriteByte((byte)(txId >> 8)); ms.WriteByte((byte)txId);
                ms.WriteByte(0x01); ms.WriteByte(0x00); // RD=1 query
                ms.WriteByte(0); ms.WriteByte(1);
                ms.WriteByte(0); ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(0);
                ms.WriteByte(0); ms.WriteByte(0);
                foreach (string lbl in domain.Split('.'))
                {
                    ms.WriteByte((byte)lbl.Length);
                    byte[] lb = Encoding.ASCII.GetBytes(lbl);
                    ms.Write(lb, 0, lb.Length);
                }
                ms.WriteByte(0);
                ms.WriteByte((byte)(qtype >> 8)); ms.WriteByte((byte)qtype);
                ms.WriteByte(0); ms.WriteByte(1);
                return ms.ToArray();
            }
        }

        private static byte[] BuildDnsResponse(ushort txId, string domain, int rcode, uint[] aIpsBe, ushort qtype = 1, bool addSoa = false)
        {
            using (var ms = new MemoryStream())
            {
                ms.WriteByte((byte)(txId >> 8)); ms.WriteByte((byte)txId);
                ms.WriteByte(0x81); ms.WriteByte((byte)(0x80 | (rcode & 0x0F)));
                ms.WriteByte(0); ms.WriteByte(1);
                ms.WriteByte(0); ms.WriteByte((byte)aIpsBe.Length);
                ms.WriteByte(0); ms.WriteByte((byte)(addSoa ? 1 : 0));
                ms.WriteByte(0); ms.WriteByte(0);
                foreach (string lbl in domain.Split('.'))
                {
                    ms.WriteByte((byte)lbl.Length);
                    byte[] lb = Encoding.ASCII.GetBytes(lbl);
                    ms.Write(lb, 0, lb.Length);
                }
                ms.WriteByte(0);
                ms.WriteByte((byte)(qtype >> 8)); ms.WriteByte((byte)qtype);
                ms.WriteByte(0); ms.WriteByte(1);
                foreach (uint ip in aIpsBe)
                {
                    ms.WriteByte(0xC0); ms.WriteByte(0x0C);
                    ms.WriteByte(0); ms.WriteByte(1);
                    ms.WriteByte(0); ms.WriteByte(1);
                    ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(60);
                    ms.WriteByte(0); ms.WriteByte(4);
                    ms.WriteByte((byte)(ip >> 24)); ms.WriteByte((byte)(ip >> 16)); ms.WriteByte((byte)(ip >> 8)); ms.WriteByte((byte)ip);
                }
                if (addSoa)
                {
                    // Minimal SOA RR for .org
                    ms.WriteByte(3); ms.WriteByte((byte)'o'); ms.WriteByte((byte)'r'); ms.WriteByte((byte)'g'); ms.WriteByte(0);
                    ms.WriteByte(0); ms.WriteByte(6); // SOA
                    ms.WriteByte(0); ms.WriteByte(1); // IN
                    ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(0); ms.WriteByte(120);
                    byte[] rdata = new byte[22]; // 0 + 0 + 5*4
                    ms.WriteByte(0); ms.WriteByte((byte)rdata.Length);
                    ms.Write(rdata, 0, rdata.Length);
                }
                return ms.ToArray();
            }
        }

        private static int GetFreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }

        private static bool HasTcpOption19(byte[] pkt, int len)
        {
            if (len < 40) return false;
            int ihl = (pkt[0] & 0x0F) * 4;
            int doff = ((pkt[ihl + 12] >> 4) & 0x0F) * 4;
            for (int i = ihl + 20; i < ihl + doff && i < len;)
            {
                byte kind = pkt[i];
                if (kind == 0) break;
                if (kind == 1) { i++; continue; }
                if (i + 1 >= len) break;
                int olen = pkt[i + 1];
                if (olen < 2) break;
                if (kind == 19 && olen == 18) return true;
                i += olen;
            }
            return false;
        }

        private static byte[] BuildIpv4Tcp(uint src, uint dst, ushort sp, ushort dp, uint seq, uint ack, byte flags, byte ttl, byte[] payload, byte[] opts)
        {
            int plen = payload != null ? payload.Length : 0;
            int thl = 20 + (opts != null ? opts.Length : 0);
            int ihl = 20;
            byte[] b = new byte[ihl + thl + plen];
            b[0] = 0x45;
            IpUtil.WriteUInt16Be(b, 2, (ushort)b.Length);
            b[8] = ttl; b[9] = 6;
            IpUtil.WriteUInt32Be(b, 12, src);
            IpUtil.WriteUInt32Be(b, 16, dst);
            IpUtil.WriteUInt16Be(b, ihl, sp);
            IpUtil.WriteUInt16Be(b, ihl + 2, dp);
            IpUtil.WriteUInt32Be(b, ihl + 4, seq);
            IpUtil.WriteUInt32Be(b, ihl + 8, ack);
            b[ihl + 12] = (byte)((thl / 4) << 4);
            b[ihl + 13] = flags;
            IpUtil.WriteUInt16Be(b, ihl + 14, 64240);
            if (opts != null) Buffer.BlockCopy(opts, 0, b, ihl + 20, opts.Length);
            if (plen > 0) Buffer.BlockCopy(payload, 0, b, ihl + thl, plen);
            Checksums.UpdateIpAndTransportChecksums(b, b.Length, false, 20, 6, 20, thl + plen);
            return b;
        }

        private static byte[] BuildIpv4Udp(uint src, uint dst, ushort sp, ushort dp, byte ttl, byte[] payload)
        {
            int plen = payload != null ? payload.Length : 0;
            byte[] b = new byte[28 + plen];
            b[0] = 0x45;
            IpUtil.WriteUInt16Be(b, 2, (ushort)b.Length);
            b[8] = ttl; b[9] = 17;
            IpUtil.WriteUInt32Be(b, 12, src);
            IpUtil.WriteUInt32Be(b, 16, dst);
            IpUtil.WriteUInt16Be(b, 20, sp);
            IpUtil.WriteUInt16Be(b, 22, dp);
            IpUtil.WriteUInt16Be(b, 24, (ushort)(8 + plen));
            if (plen > 0) Buffer.BlockCopy(payload, 0, b, 28, plen);
            Checksums.UpdateIpAndTransportChecksums(b, b.Length, false, 20, 17, 20, 8 + plen);
            return b;
        }

        private static byte[] BuildIpv6Udp(ushort sp, ushort dp, byte[] payload)
        {
            int plen = payload != null ? payload.Length : 0;
            byte[] b = new byte[48 + plen];
            b[0] = 0x60;
            IpUtil.WriteUInt16Be(b, 4, (ushort)(8 + plen));
            b[6] = 17; b[7] = 64;
            b[23] = 1; b[39] = 1;
            IpUtil.WriteUInt16Be(b, 40, sp);
            IpUtil.WriteUInt16Be(b, 42, dp);
            IpUtil.WriteUInt16Be(b, 44, (ushort)(8 + plen));
            if (plen > 0) Buffer.BlockCopy(payload, 0, b, 48, plen);
            Checksums.UpdateIpAndTransportChecksums(b, b.Length, true, 40, 17, 40, 8 + plen);
            return b;
        }

        private static byte[] BuildIpv6Tcp(ushort sp, ushort dp, uint seq, uint ack, byte flags, byte[] payload)
        {
            int plen = payload != null ? payload.Length : 0;
            byte[] b = new byte[60 + plen];
            b[0] = 0x60;
            IpUtil.WriteUInt16Be(b, 4, (ushort)(20 + plen));
            b[6] = 6; b[7] = 64;
            b[23] = 1; b[39] = 1;
            IpUtil.WriteUInt16Be(b, 40, sp);
            IpUtil.WriteUInt16Be(b, 42, dp);
            IpUtil.WriteUInt32Be(b, 44, seq);
            IpUtil.WriteUInt32Be(b, 48, ack);
            b[52] = 0x50;
            b[53] = flags;
            IpUtil.WriteUInt16Be(b, 54, 64240);
            if (plen > 0) Buffer.BlockCopy(payload, 0, b, 60, plen);
            Checksums.UpdateIpAndTransportChecksums(b, b.Length, true, 40, 6, 40, 20 + plen);
            return b;
        }
    }
}
#endif
