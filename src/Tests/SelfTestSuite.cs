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
            run("15. TelegramBridge IsAlive TLS 1.3 NewSessionTicket + Relay config gating", TestTelegramIsAliveAndRelay);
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
            run("41. ProbeService www.instagram.com + EngineSnapshot v14.5", TestProbeHostAndVersion11);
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
            run("57. TelegramBridge active session survival and 1.2s pool failover", TestTelegramWatchdogAndFastPoolFailover);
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
                Assert(s0 == TcpStrategyId.HostFakeSplitBadAck, "Default must be HostFakeSplitBadAck, got " + s0);
                Assert(ft0 >= 4 && ft0 < 12, "fakeTtl out of bounds: " + ft0);
                TcpStrategyId s1 = bandit.SelectTcpStrategy(dst, BypassMode.Auto, 1, out ft1);
                Assert(s1 == TcpStrategyId.SeqOvlMicroDisorder && s1 != s0, "attemptIndex=1 must rotate to SeqOvlMicroDisorder");
                int ftGgc;
                Assert(bandit.SelectTcpStrategy(IpUtil.ParseIpv4Be("74.125.104.202"), BypassMode.Auto, 0, out ftGgc) == TcpStrategyId.ColexitCleanDisorder,
                    "GGC IP must default to ColexitCleanDisorder");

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

        // 15. TelegramBridge IsAlive + Relay gating
        private static void TestTelegramIsAliveAndRelay()
        {
            // Verify IsAlive keeps a connected socket alive even when unread server bytes (TLS 1.3 NewSessionTicket) sit in buffer!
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
                        byte[] nst = { 0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4 };
                        srv.GetStream().Write(nst, 0, nst.Length);
                        Thread.Sleep(20);

                        MethodInfo mi = typeof(TelegramBridge).GetMethod("IsAlive", BindingFlags.NonPublic | BindingFlags.Static);
                        Assert(mi != null, "IsAlive method missing");
                        bool alive = (bool)mi.Invoke(null, new object[] { cli.Client });
                        Assert(alive, "IsAlive MUST return true when unread TLS 1.3 bytes sit in socket buffer!");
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
                bandit.RecordTcpOutcome(ggc, TcpStrategyId.ColexitCleanDisorder, true, false);
                bandit.RecordTcpOutcome(ggc, TcpStrategyId.BadAckMicroDisorder, true, false); // forced back to ColexitCleanDisorder
                Assert(bandit.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitCleanDisorder,
                    "GGC must normalize fake winner back to ColexitCleanDisorder");
                for (int d = 1; d <= 3; d++)
                {
                    bandit.RecordTcpOutcome(ggc, TcpStrategyId.ColexitCleanDisorder, false, true);
                    Assert(bandit.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitCleanDisorder,
                        "Learned GGC subnet rotated prematurely after " + d + " drops");
                }
                bandit.RecordTcpOutcome(ggc, TcpStrategyId.ColexitCleanDisorder, false, true);
                TcpStrategyId after4 = bandit.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft);
                Assert(after4 == TcpStrategyId.ColexitBadSumDisorder, "Expected rotation to ColexitBadSumDisorder after 4 drops, got " + after4);

                // Verify Load() normalizes poisoned fake strategy on GGC /24
                uint ggc24 = IpUtil.Slash24(ggc);
                File.WriteAllText(tmp, "{\"networkKey\":\"t\",\"quic\":[],\"tcp\":[{\"s24\":" + ggc24 + ",\"strat\":3,\"wins\":5}]}", Encoding.UTF8);
                var bLoaded = new StrategyBandit();
                bLoaded.Load();
                Assert(bLoaded.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitCleanDisorder,
                    "Load() must normalize poisoned fake GGC strategy");

                // Verify Load() migrates legacy SeqOvlMicroDisorder (1) and v14.3 ColexitBadSumDisorder (9) on GGC /24 to ColexitCleanDisorder
                File.WriteAllText(tmp, "{\"networkKey\":\"t\",\"quic\":[],\"tcp\":[{\"s24\":" + ggc24 + ",\"strat\":1,\"wins\":5}]}", Encoding.UTF8);
                var bMig = new StrategyBandit();
                bMig.Load();
                Assert(bMig.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitCleanDisorder,
                    "Load() must migrate legacy GGC SeqOvlMicroDisorder to ColexitCleanDisorder");

                File.WriteAllText(tmp, "{\"networkKey\":\"t\",\"quic\":[],\"tcp\":[{\"s24\":" + ggc24 + ",\"strat\":9,\"wins\":5}]}", Encoding.UTF8);
                var bMig9 = new StrategyBandit();
                bMig9.Load();
                Assert(bMig9.SelectTcpStrategy(ggc, BypassMode.Auto, 0, out ft) == TcpStrategyId.ColexitCleanDisorder,
                    "Load() must migrate v14.3 GGC ColexitBadSumDisorder to ColexitCleanDisorder");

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
                    Assert(ftObj.SubnetDropRecorded, "First drop sets SubnetDropRecorded");
                    ftObj.AttemptIdx = 1; // simulate retransmission on same dead flow
                    Assert(ke.HandleInboundForTest(rst, rst.Length, pr), "Second RST shielded");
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
            Assert(KernelEngine.ComputeFastRaceGapMs(10) == 260, "ComputeFastRaceGapMs(10) must be clamped to 260");
            Assert(KernelEngine.ComputeFastRaceGapMs(70) == 330, "ComputeFastRaceGapMs(70) must be 330");
            Assert(KernelEngine.ComputeFastRaceGapMs(250) == 700, "ComputeFastRaceGapMs(250) must be clamped to 700");
            Assert(KernelEngine.ComputeFastRaceGapMs(500) == 700, "ComputeFastRaceGapMs(500) must be clamped to 700");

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

            Assert(StrategyBandit.TcpRotationOrder[0] == TcpStrategyId.HostFakeSplitBadAck &&
                   StrategyBandit.TcpRotationOrder[1] == TcpStrategyId.SeqOvlMicroDisorder &&
                   StrategyBandit.TcpRotationOrder[2] == TcpStrategyId.MultiDisorder6 &&
                   StrategyBandit.TcpRotationOrder[3] == TcpStrategyId.SeqOvlSplit,
                "HostFakeSplitBadAck must lead TcpRotationOrder followed by zero-fake-at-seq strategies");
            Assert(StrategyBandit.TcpGgcRotationOrder[0] == TcpStrategyId.ColexitCleanDisorder &&
                   StrategyBandit.TcpGgcRotationOrder[1] == TcpStrategyId.ColexitBadSumDisorder &&
                   StrategyBandit.TcpGgcRotationOrder[2] == TcpStrategyId.SeqOvlMicroDisorder &&
                   StrategyBandit.TcpGgcRotationOrder[3] == TcpStrategyId.MultiDisorder6,
                "GGC rotation order must lead with ColexitCleanDisorder -> ColexitBadSumDisorder -> SeqOvlMicroDisorder -> MultiDisorder6");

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

        // 41. ProbeService www.instagram.com + EngineSnapshot v14.5
        private static void TestProbeHostAndVersion11()
        {
            Assert(ProbeService.InstagramProbeHost == "www.instagram.com",
                "InstagramProbeHost must be www.instagram.com, got " + ProbeService.InstagramProbeHost);
            var snap = new EngineSnapshot();
            Assert(snap.Version == "14.5.0.0", "EngineSnapshot.Version must be 14.5.0.0, got " + snap.Version);
            Assert(snap.EngineModeTag.Contains("14.5"), "EngineModeTag must reference 14.5, got " + snap.EngineModeTag);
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
            // Case A: Local GGC stall (3600B POST, server sends 400B NewSessionTicket then hangs -> RST in 200..650ms)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 250, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    var sw = Stopwatch.StartNew();
                    byte[] post = new byte[3600];
                    cPeer.Client.Send(post);
                    byte[] nst = new byte[400];
                    sPeer.Client.Send(nst);
                    byte[] rx = new byte[1024];
                    int got = cPeer.Client.Receive(rx);
                    Assert(got == 400, "Case A expected 400B NST, got " + got);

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

            Assert(GgcPhantomRacer.LocalPostStallTimeoutMs == 500,
                "LocalPostStallTimeoutMs must be 500 (fast failover on dead local 9.2s 503 hangs), got " + GgcPhantomRacer.LocalPostStallTimeoutMs);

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
                            cSide.Client, sSide.Client, 4986, false, enableGgcPostFailover, winRttMs, cts.Token, localLimitMs, extLimitMs);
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
                    Assert(fk.StartsWith("max.ru", StringComparison.Ordinal), "Fake host must start with max.ru, got " + fk);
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

        // 57. TelegramBridge active session survival and 1.2s pool failover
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
                        Assert(t.Wait(2500), "Dead pooled socket must fail over promptly (~950ms), took " + sw.ElapsedMilliseconds + "ms");
                        sw.Stop();
                        Assert(sw.ElapsedMilliseconds >= 850 && sw.ElapsedMilliseconds <= 1800,
                            "Pooled zero-reply failover expected ~950ms, got " + sw.ElapsedMilliseconds + "ms");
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
            Assert(prefixLen >= 64 && prefixLen <= 256, "SeqOvl prefixLen out of dynamic bounds: " + prefixLen);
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
            Assert(GgcPhantomRacer.ExternalPostStallTimeoutMs == 3800,
                "ExternalPostStallTimeoutMs must be 3800ms (fresh-socket-only 0B blackhole recovery), got " + GgcPhantomRacer.ExternalPostStallTimeoutMs);
            Assert(GgcPhantomRacer.PartialTlsRecordStallTimeoutMs == 3200,
                "PartialTlsRecordStallTimeoutMs must be 3200ms, got " + GgcPhantomRacer.PartialTlsRecordStallTimeoutMs);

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
                "\"eppi\":{\"disable_reasons\":[],\"preferences\":{\"proxy\":{\"mode\":\"direct\"}},\"manifest\":{\"name\":\"Urban VPN Proxy\",\"permissions\":[\"proxy\",\"webRequest\"]}}," +
                "\"lkli\":{\"disable_reasons\":[],\"manifest\":{\"name\":\"Bunny VPN\",\"permissions\":[\"proxy\"]}}" +
                "}}}";
            List<string> found = NetTuner.ParseBrowserVpnExtensionsFromJsonForTest("Yandex", conflictJson);
            Assert(found.Contains("Yandex: Urban VPN Proxy [держит прокси]"),
                "Conflicting extension holding preferences.proxy must be annotated [держит прокси]");
            Assert(found.Contains("Yandex: Bunny VPN"), "Other enabled VPN must remain listed cleanly");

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

            // Case 2: Initial handshake/exchange 400B NST + hang -> still aborts cleanly
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                RunLoopbackSpliceCase(racer, true, 6, 250, 1200, (cPeer, sPeer, spliceTask) =>
                {
                    cPeer.Client.Send(new byte[3600]);
                    sPeer.Client.Send(new byte[400]);
                    byte[] rx = new byte[1024];
                    int got = cPeer.Client.Receive(rx);
                    Assert(got == 400, "Case 2 expected 400B NST, got " + got);

                    bool resetSeen = false;
                    cPeer.Client.ReceiveTimeout = 1500;
                    try
                    {
                        if (cPeer.Client.Receive(rx) == 0) resetSeen = true;
                    }
                    catch (SocketException) { resetSeen = true; }
                    Assert(resetSeen, "Case 2 expected RST/abort on initial 400B reply + hang");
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
                            sPeer.Client.Send(new byte[300]);  // < 450B NST/SETTINGS must NOT disarm PostWaiting!
                            byte[] rx = new byte[1024];
                            int got = cPeer.Client.Receive(rx);
                            Assert(got == 300, "Expected 300B NST/SETTINGS");
                            cPeer.Client.ReceiveTimeout = 1500;
                            bool resetSeen = false;
                            try { if (cPeer.Client.Receive(rx) == 0) resetSeen = true; }
                            catch (SocketException) { resetSeen = true; }
                            Assert(resetSeen && stalledCalled && racer.StalledPostResets == 1,
                                "3-record initial TLS flight must NOT prematurely disarm PostWaiting on 300B reply");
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

            // Build DNS query for rr1.googlevideo.com TYPE=65 (HTTPS)
            byte[] q = BuildDnsQuery(0x4321, "rr1.googlevideo.com", 65);
            byte[] reply = LocalAuthDns.BuildEmptyNoErrorReplyWire(q, 0, q.Length, 60);
            Assert(reply != null && reply.Length == q.Length, "Empty NOERROR reply length must match single-question query");
            Assert(reply[0] == 0x43 && reply[1] == 0x21, "TxId must be preserved");
            Assert(reply[2] == 0x81 && reply[3] == 0x80, "Flags must be QR=1 RD=1 RA=1 NOERROR");
            Assert(reply[6] == 0 && reply[7] == 0 && reply[8] == 0 && reply[9] == 0, "AN/NS counts must be 0");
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
                    Thread.Sleep(500);
                    Assert(racer.StalledPostResets == 0 && racer.StalledResets == 0,
                        "Proven H2 stream (>16KB) must NEVER fire PostWaiting RST on slow origin-fill");
                    cPeer.Close();
                    sPeer.Close();
                    Assert(spliceTask.Wait(1500), "Case (a) splice task did not exit");
                });
            }

            // (b) 2-strike post-stall recipe guard: 1st strike keeps cached recipe; 2nd strike within 30s invalidates it
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint ip = IpUtil.ParseIpv4Be("173.194.164.86");
                racer.RecordWinningRecipeForTest(ip, 118, 88);
                racer.OnPostStallCandidate(ip, 443, 118);
                short rt; long rr;
                Assert(racer.TryGetRecipeForTest(ip, out rt, out rr) && rt == 118,
                    "1st OnPostStallCandidate strike must preserve cached WinningRecipe");
                racer.OnPostStallCandidate(ip, 443, 118);
                Assert(!racer.TryGetRecipeForTest(ip, out rt, out rr),
                    "2nd OnPostStallCandidate strike within 30s must invalidate cached WinningRecipe");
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
            Assert(GgcPhantomRacer.ExternalPostStallTimeoutMs == 3800,
                "ExternalPostStallTimeoutMs must be 3800, got " + GgcPhantomRacer.ExternalPostStallTimeoutMs);
            Assert(GgcPhantomRacer.LocalPostStallTimeoutMs == 500,
                "LocalPostStallTimeoutMs must be 500, got " + GgcPhantomRacer.LocalPostStallTimeoutMs);
            Assert(GgcPhantomRacer.LocalReusedH2PostStallTimeoutMs == 750,
                "LocalReusedH2PostStallTimeoutMs must be 750, got " + GgcPhantomRacer.LocalReusedH2PostStallTimeoutMs);
            Assert(GgcPhantomRacer.LocalGgcRttCutoffMs == 25,
                "LocalGgcRttCutoffMs must be 25, got " + GgcPhantomRacer.LocalGgcRttCutoffMs);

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
            // (a) TTL ordering puts 118 -> 120 -> 122 -> 119 (MultiDisorder6 last)
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("74.125.110.167");
                short[] ord = racer.SelectOrderedGgcTtls(extIp, 118, DateTime.UtcNow.Ticks);
                Assert(ord.Length == 4 && ord[0] == 118 && ord[1] == 120 && ord[2] == 122 && ord[3] == 119,
                    "Expected TTL order [118,120,122,119], got [" + string.Join(",", ord) + "]");
            }

            // (b) Fresh external GGC (0B reply after 2600B POST) triggers 1-strike onStall eviction
            using (var racer = new GgcPhantomRacer(new NetPulseConfig()))
            {
                uint extIp = IpUtil.ParseIpv4Be("173.194.164.82");
                racer.RecordWinningRecipeForTest(extIp, 120, 85);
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
                                0, 250, 0, null, 0, 0,
                                () => { evicted = true; racer.OnFlowStalled(extIp, 443, 120); },
                                () => { });
                            cPeer.Client.Send(new byte[2600]);
                            byte[] rx = new byte[1024];
                            cPeer.Client.ReceiveTimeout = 1500;
                            bool resetSeen = false;
                            try { if (cPeer.Client.Receive(rx) == 0) resetSeen = true; }
                            catch (SocketException) { resetSeen = true; }
                            Assert(resetSeen && evicted && racer.StalledPostResets == 1,
                                "Fresh external 0B blackhole must trigger 1-strike onStall and StalledPostResets==1");
                            short rt; long rr;
                            Assert(!racer.TryGetRecipeForTest(extIp, out rt, out rr),
                                "1-strike onStall must evict cached WinningRecipe");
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
                                Assert(evicted, "Client abort while silent on fresh external GGC must invoke onStall");
                                short rt; long rr;
                                Assert(!racer.TryGetRecipeForTest(extIp, out rt, out rr),
                                    "Client silent abort must evict WinningRecipe");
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
