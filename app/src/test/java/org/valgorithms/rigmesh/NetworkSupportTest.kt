package org.valgorithms.rigmesh

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.valgorithms.rigmesh.network.CipherSuite
import org.valgorithms.rigmesh.network.ExitCandidate
import org.valgorithms.rigmesh.network.ExitNodePool
import org.valgorithms.rigmesh.network.HttpConnectCodec
import org.valgorithms.rigmesh.network.IpRangeMatcher
import org.valgorithms.rigmesh.network.LanTargetRule
import org.valgorithms.rigmesh.network.LoopbackBindGuard
import org.valgorithms.rigmesh.network.MuxFrame
import org.valgorithms.rigmesh.network.NetControlCodec
import org.valgorithms.rigmesh.network.NetOpenRequest
import org.valgorithms.rigmesh.network.NetReadyResponse
import org.valgorithms.rigmesh.network.NetworkConditionDetector
import org.valgorithms.rigmesh.network.NetworkExitDescriptor
import org.valgorithms.rigmesh.network.NetworkPathKind
import org.valgorithms.rigmesh.network.NetworkRouteDescriptor
import org.valgorithms.rigmesh.network.NetworkRouteKind
import org.valgorithms.rigmesh.network.NetworkTunnelDescriptor
import org.valgorithms.rigmesh.network.NoOpAndroidVpnBridge
import org.valgorithms.rigmesh.network.ObservedNetworkConditions
import org.valgorithms.rigmesh.network.ProxyProtocol
import org.valgorithms.rigmesh.network.Socks5Codec
import org.valgorithms.rigmesh.network.Socks5ProtocolException
import org.valgorithms.rigmesh.network.StaticDnsResolver
import org.valgorithms.rigmesh.network.TargetAuthorizer
import org.valgorithms.rigmesh.network.TrafficProfile
import org.valgorithms.rigmesh.network.TrafficProfileConfig
import org.valgorithms.rigmesh.network.VpnTunnelConfig
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.policy.NetworkShareContext
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Base64

class NetworkSupportTest {

    private fun pairedIdentities(): Triple<DeviceIdentity, DeviceIdentity, TrustStore> {
        val client = DeviceIdentity.generate()
        val server = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(client.peerId, client.publicKey, "android-client", setOf("observe", "net_internet_proxy")))
            trust(TrustedPeer(server.peerId, server.publicKey, "desktop-exit", setOf("observe", "net_internet_proxy")))
        }
        return Triple(client, server, trust)
    }

    @Test
    fun v2HandshakeNegotiatesAes256GcmRejectsDowngradeTamperingAndFallsBackToV1() {
        val (client, server, trust) = pairedIdentities()

        // 1. V2 negotiation picks server's preferred mutually supported cipher (AES-256-GCM) and max padding
        val hsClient = SessionHandshake(
            identity = client,
            trustStore = trust,
            isServer = false,
            preferredCiphers = listOf(CipherSuite.XChaCha20Poly1305, CipherSuite.Aes256Gcm),
            paddingBucketBytes = 128,
        )
        val hsServer = SessionHandshake(
            identity = server,
            trustStore = trust,
            isServer = true,
            preferredCiphers = listOf(CipherSuite.Aes256Gcm, CipherSuite.XChaCha20Poly1305),
            paddingBucketBytes = 256,
        )
        val clientHello = hsClient.createHello()
        val serverHello = hsServer.createHello()
        assertEquals(2, clientHello.getInt("hs_version"))
        assertEquals(2, serverHello.getInt("hs_version"))
        assertEquals(128, clientHello.getInt("padding_bucket"))
        assertEquals(256, serverHello.getInt("padding_bucket"))

        // Tampering with ciphers or padding_bucket breaks Ed25519 signature
        val tamperedCiphers = JSONObject(clientHello.toString())
            .put("ciphers", JSONArray(listOf("xchacha20-poly1305")))
        try {
            hsServer.complete(tamperedCiphers)
            fail("Cipher list tampering must fail signature verification")
        } catch (_: SecurityException) {
        }

        val tamperedPadding = JSONObject(clientHello.toString()).put("padding_bucket", 0)
        try {
            hsServer.complete(tamperedPadding)
            fail("Padding downgrade tampering must fail signature verification")
        } catch (_: SecurityException) {
        }

        // Stripping hs_version to force V1 downgrade also breaks signature verification
        val strippedToV1 = JSONObject(clientHello.toString()).apply {
            remove("hs_version")
            remove("ciphers")
            remove("padding_bucket")
        }
        try {
            hsServer.complete(strippedToV1)
            fail("Stripping V2 fields to downgrade to V1 must fail signature verification")
        } catch (_: SecurityException) {
        }

        // Authentic V2 completion succeeds with AES-256-GCM + 256B bucketed padding
        val clientSession = hsClient.complete(serverHello)
        val serverSession = hsServer.complete(clientHello)
        assertEquals(CipherSuite.Aes256Gcm, clientSession.cipherSuite)
        assertEquals(CipherSuite.Aes256Gcm, serverSession.cipherSuite)
        assertEquals(256, clientSession.paddingBucketBytes)
        assertEquals(256, serverSession.paddingBucketBytes)

        // Wire length bucketing: different small plaintexts produce identical packet lengths (8 seq + 256 padded + 16 tag = 280)
        val pktShort = clientSession.encrypt("hi".toByteArray(StandardCharsets.UTF_8))
        val pktMedium = clientSession.encrypt("A".repeat(200).toByteArray(StandardCharsets.UTF_8))
        assertEquals(8 + 256 + 16, pktShort.size)
        assertEquals(8 + 256 + 16, pktMedium.size)
        assertEquals("hi", String(serverSession.decrypt(pktShort), StandardCharsets.UTF_8))
        assertEquals("A".repeat(200), String(serverSession.decrypt(pktMedium), StandardCharsets.UTF_8))

        // Larger payload rounds up cleanly to next 256-byte bucket (4 + 300 = 304 -> 512)
        val pktBig = serverSession.encrypt("B".repeat(300).toByteArray(StandardCharsets.UTF_8))
        assertEquals(8 + 512 + 16, pktBig.size)
        assertEquals("B".repeat(300), String(clientSession.decrypt(pktBig), StandardCharsets.UTF_8))

        // Bit flip in AES-GCM ciphertext must be rejected
        val badPkt = pktShort.copyOf()
        badPkt[badPkt.size - 1] = (badPkt[badPkt.size - 1].toInt() xor 0x40).toByte()
        try {
            serverSession.decrypt(badPkt)
            fail("Tampered AES-GCM packet must fail authentication")
        } catch (_: SecurityException) {
        }

        // 2. V1 peer talking to V2 peer falls back cleanly to XChaCha20Poly1305 with 0 padding
        val v1Client = SessionHandshake(client, trust, isServer = false)
        val v2Server = SessionHandshake(
            server,
            trust,
            isServer = true,
            preferredCiphers = listOf(CipherSuite.Aes256Gcm, CipherSuite.XChaCha20Poly1305),
            paddingBucketBytes = 256,
        )
        val hV1 = v1Client.createHello()
        val hV2 = v2Server.createHello()
        assertFalse(hV1.has("hs_version"))
        assertEquals(2, hV2.getInt("hs_version"))

        val sV1 = v1Client.complete(hV2)
        val sV2 = v2Server.complete(hV1)
        assertEquals(CipherSuite.XChaCha20Poly1305, sV1.cipherSuite)
        assertEquals(CipherSuite.XChaCha20Poly1305, sV2.cipherSuite)
        assertEquals(0, sV1.paddingBucketBytes)
        assertEquals(0, sV2.paddingBucketBytes)
        val msg = sV1.encrypt("v1-interop".toByteArray(StandardCharsets.UTF_8))
        assertEquals("v1-interop", String(sV2.decrypt(msg), StandardCharsets.UTF_8))
    }

    @Test
    fun forwardSecretRekeyAndPhpInteropVectorsMatchByteForByte() {
        val dec = Base64.getDecoder()
        val key = ByteArray(32) { 0x11 }
        val salt = ByteArray(16) { 0x22 }

        // PHP libsodium sodium_crypto_generichash keyed BLAKE2b interop vectors
        val derivedKey = SecureSession.keyedBlake2b("RIGMESH-REKEY-KEY|C2S|1".toByteArray(StandardCharsets.US_ASCII), key, 32)
        val derivedSalt = SecureSession.keyedBlake2b("RIGMESH-REKEY-SALT|C2S|1".toByteArray(StandardCharsets.US_ASCII), salt, 16)
        assertArrayEquals(dec.decode("499B8hjAg8Jczo12P6ufe2kPAnwZbv1aaydakikxngY="), derivedKey)
        assertArrayEquals(dec.decode("PAFxrYiHpmVNQbswlRhClw=="), derivedSalt)

        // PHP AES-256-GCM packet interop vector (seq=1, ad="C2S"||seq, nonce=salt[0..3]||seq, pt="hello-gcm")
        val gcmSession = SecureSession(
            remotePeerId = "peer_test",
            txKey = key,
            rxKey = key,
            txSalt = salt,
            rxSalt = salt,
            txDirTag = "S2C",
            rxDirTag = "C2S",
            cipherSuite = CipherSuite.Aes256Gcm,
        )
        val decryptedFromPhp = gcmSession.decrypt(dec.decode("AAAAAAAAAAGo4bzPIvOUBtmpWjO4aS9pL1MNmdPb4lLL"))
        assertEquals("hello-gcm", String(decryptedFromPhp, StandardCharsets.UTF_8))

        // Session rekey advances to independent epoch keys and rejects cross-epoch packets
        val (client, server, trust) = pairedIdentities()
        val hsC = SessionHandshake(client, trust, false, listOf(CipherSuite.Aes256Gcm), 256)
        val hsS = SessionHandshake(server, trust, true, listOf(CipherSuite.Aes256Gcm), 256)
        val c0 = hsC.complete(hsS.createHello())
        val s0 = hsS.complete(hsC.createHello())
        assertEquals("epoch0", String(s0.decrypt(c0.encrypt("epoch0".toByteArray())), StandardCharsets.UTF_8))

        val c1 = c0.rekey(1)
        val s1 = s0.rekey(1)
        assertEquals(0L, c1.sendSeq())
        val pktEpoch1 = c1.encrypt("epoch1-secret".toByteArray())
        assertEquals("epoch1-secret", String(s1.decrypt(pktEpoch1), StandardCharsets.UTF_8))
        try {
            s0.decrypt(pktEpoch1)
            fail("Old epoch session must not decrypt rekeyed epoch packet")
        } catch (_: SecurityException) {
        }
    }

    @Test
    fun ipRangeMatcherBlocksSsrfNonPublicAddressesIncludingIpv4MappedIpv6() {
        // Explicit SSRF negative controls
        val blockedIps = listOf(
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fe80::1%wlan0",
            "ff02::1",
            "64:ff9b::1.1.1.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "2001::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "3fff::1",
            "0177.0.0.1", // octal obfuscation rejected (fail-closed)
            "not-an-ip",
        )
        for (ip in blockedIps) {
            assertTrue("Expected $ip to be classified as non-public", IpRangeMatcher.isNonPublic(ip))
            assertFalse("Expected $ip NOT to be classified as public", IpRangeMatcher.isPublic(ip))
        }

        // Legitimate globally routable public IPs
        val publicIps = listOf(
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        )
        for (ip in publicIps) {
            assertFalse("Expected $ip to be public", IpRangeMatcher.isNonPublic(ip))
            assertTrue("Expected $ip to pass isPublic", IpRangeMatcher.isPublic(ip))
        }

        // CIDR matching including IPv4-mapped IPv6 unwrapping
        assertTrue(IpRangeMatcher.matchesCidr("192.168.1.42", "192.168.1.0/24"))
        assertTrue(IpRangeMatcher.matchesCidr("::ffff:192.168.1.42", "192.168.1.0/24"))
        assertFalse(IpRangeMatcher.matchesCidr("192.168.2.42", "192.168.1.0/24"))
        assertTrue(IpRangeMatcher.matchesCidr("fd00:abcd::42", "fd00:abcd::/32"))
        assertEquals("127.0.0.1", IpRangeMatcher.canonicalize("::ffff:127.0.0.1"))
    }

    @Test
    fun targetAuthorizerRejectsMixedMultiRecordDnsAndEnforcesLanAllowlist() {
        val dns = StaticDnsResolver(
            mapOf(
                "public.example" to listOf("93.184.216.34", "2606:4700:4700::1111"),
                "rebinding.example" to listOf("93.184.216.34", "169.254.169.254"),
                "mapped-ssrf.example" to listOf("93.184.216.34", "::ffff:127.0.0.1"),
                "printer.lan" to listOf("192.168.1.50"),
                "mixed-lan.lan" to listOf("192.168.1.50", "192.168.99.5"),
                "loopback-alias.lan" to listOf("127.0.0.1"),
            )
        )
        val authorizer = TargetAuthorizer(dns)

        // Public multi-record host succeeds and pins canonical IP
        val ok = authorizer.authorizeInternetProxy("public.example", 443)
        assertTrue(ok.allowed)
        assertEquals("93.184.216.34", ok.pinnedIp)
        assertEquals(listOf("93.184.216.34", "2606:4700:4700::1111"), ok.resolvedIps)

        // Any blocked record in a multi-record DNS answer fails the entire authorization
        val mixedBlocked = authorizer.authorizeInternetProxy("rebinding.example", 443)
        assertFalse(mixedBlocked.allowed)
        assertNull(mixedBlocked.pinnedIp)

        val mappedBlocked = authorizer.authorizeInternetProxy("mapped-ssrf.example", 443)
        assertFalse(mappedBlocked.allowed)

        // Disallowed proxy port fails before connect
        assertFalse(authorizer.authorizeInternetProxy("public.example", 22).allowed)

        // LAN allowlist rules
        val rules = LanTargetRule.parseAll(
            listOf(
                "192.168.1.0/24:80,443,9100-9105",
                "[fd00:1234::/64]:8443",
            )
        )
        val lanOk = authorizer.authorizeLanTarget("printer.lan", 9100, rules)
        assertTrue(lanOk.allowed)
        assertEquals("192.168.1.50", lanOk.pinnedIp)

        assertFalse(authorizer.authorizeLanTarget("printer.lan", 22, rules).allowed)
        assertFalse(authorizer.authorizeLanTarget("mixed-lan.lan", 9100, rules).allowed)
        assertFalse(authorizer.authorizeLanTarget("loopback-alias.lan", 9100, rules).allowed)
        assertTrue(authorizer.authorizeLanTarget("fd00:1234::99", 8443, rules).allowed)
    }

    @Test
    fun exitNodePoolFailoverCircuitBreakerCooldownAndProfileAdaptation() {
        val pool = ExitNodePool(
            failureThreshold = 2,
            circuitCooldownMs = 30_000L,
            switchCooldownMs = 10_000L,
            ewmaAlpha = 0.5,
            rttHysteresisMarginMs = 15.0,
        )
        val primary = ExitCandidate("peer_home", NetworkPathKind.DirectLanTcp, "home-lan", priority = 0)
        val backup = ExitCandidate("peer_home", NetworkPathKind.BlindRelayTls, "home-relay", priority = 1)
        val batteryExit = ExitCandidate("peer_phone", NetworkPathKind.DirectWanUdp, "phone-exit", priority = 0, onBattery = true, onMeteredNetwork = true)

        pool.register(batteryExit)
        pool.register(backup)
        pool.register(primary)

        // Selects primary (unmetered, mains-powered, direct LAN)
        assertEquals(primary.key, pool.selectActive(nowMs = 1_000L)?.key)
        pool.recordSuccess(primary.peerId, primary.pathKind, rttMs = 10.0, nowMs = 1_100L)
        pool.recordSuccess(primary.peerId, primary.pathKind, rttMs = 20.0, nowMs = 1_200L)
        assertEquals(15.0, pool.ewmaRttMs(primary.peerId, primary.pathKind)!!, 0.001)

        // Single failure does not trip circuit breaker (threshold = 2)
        assertEquals(primary.key, pool.recordFailure(primary.peerId, primary.pathKind, "timeout", nowMs = 2_000L)?.key)
        assertFalse(pool.isCircuitOpen(primary.peerId, primary.pathKind, nowMs = 2_000L))

        // Second consecutive failure opens circuit and immediately fails over to backup (not battery/metered exit)
        val failedOver = pool.recordFailure(primary.peerId, primary.pathKind, "timeout 192.168.1.99", nowMs = 2_500L)
        assertEquals(backup.key, failedOver?.key)
        assertTrue(pool.isCircuitOpen(primary.peerId, primary.pathKind, nowMs = 10_000L))
        assertEquals(1, pool.failoverCount())
        assertTrue(pool.history().none { it.reason.contains("192.168.1.99") })

        // Before circuit cooldown expires (32_500L), primary remains skipped
        assertEquals(backup.key, pool.selectActive(nowMs = 20_000L)?.key)

        // After circuit cooldown + switch cooldown, primary recovers once probe succeeds
        assertFalse(pool.isCircuitOpen(primary.peerId, primary.pathKind, nowMs = 35_000L))
        pool.recordSuccess(primary.peerId, primary.pathKind, rttMs = 8.0, nowMs = 35_000L)
        assertEquals(primary.key, pool.selectActive(nowMs = 35_500L)?.key)
        assertEquals(2, pool.failoverCount())
        assertTrue(pool.history().any { it.reason.startsWith("circuit_open:timeout") })
        assertTrue(pool.history().any { it.reason == "preferred_candidate_recovery" })

        // TrafficProfileConfig defaults and NetworkConditionDetector adaptation
        val lanCfg = NetworkConditionDetector.resolveConfig(
            TrafficProfile.Auto,
            ObservedNetworkConditions(isLanReachable = true, isWifi = true),
        )
        assertEquals(TrafficProfile.DirectLan, lanCfg.profile)
        assertEquals(0, lanCfg.paddingBucketBytes)
        assertEquals(65_536, lanCfg.maxChunkBytes)
        assertEquals(60, lanCfg.keepaliveSeconds)
        assertFalse(lanCfg.requireOuterTls)

        val wifiCfg = NetworkConditionDetector.resolveConfig(
            TrafficProfile.Auto,
            ObservedNetworkConditions(isWifi = true, isPublicOrCaptiveWifi = true),
        )
        assertEquals(TrafficProfile.PublicWifi, wifiCfg.profile)
        assertEquals(256, wifiCfg.paddingBucketBytes)
        assertEquals(16_384, wifiCfg.maxChunkBytes)
        assertEquals(25, wifiCfg.keepaliveSeconds)
        assertTrue(wifiCfg.requireOuterTls)

        val strictCfg = NetworkConditionDetector.resolveConfig(
            TrafficProfile.Auto,
            ObservedNetworkConditions(isWifi = true, udpBlocked = true),
        )
        assertEquals(TrafficProfile.StrictFirewall, strictCfg.profile)
        assertEquals(512, strictCfg.paddingBucketBytes)
        assertEquals(15, strictCfg.keepaliveSeconds)
        assertTrue(strictCfg.requireOuterTls)

        val cellCfg = NetworkConditionDetector.resolveConfig(
            TrafficProfile.Auto,
            ObservedNetworkConditions(isCellular = true, isMetered = true),
        )
        assertEquals(TrafficProfile.CellularMetered, cellCfg.profile)
        assertEquals(0, cellCfg.paddingBucketBytes)
        assertEquals(1_200, cellCfg.maxChunkBytes)
        assertEquals(45, cellCfg.keepaliveSeconds)
        assertFalse(cellCfg.requireOuterTls)

        // UDP-blocked cellular hotspot must escalate to StrictFirewall (outer TLS) rather than CellularMetered
        val blockedCellCfg = NetworkConditionDetector.resolveConfig(
            TrafficProfile.Auto,
            ObservedNetworkConditions(isCellular = true, isMetered = true, udpBlocked = true),
        )
        assertEquals(TrafficProfile.StrictFirewall, blockedCellCfg.profile)
        assertTrue(blockedCellCfg.requireOuterTls)

        // Metered public/captive Wi-Fi must still require outer TLS + padding (PublicWifi), not CellularMetered
        val meteredPublicWifiCfg = NetworkConditionDetector.resolveConfig(
            TrafficProfile.Auto,
            ObservedNetworkConditions(isWifi = true, isPublicOrCaptiveWifi = true, isMetered = true),
        )
        assertEquals(TrafficProfile.PublicWifi, meteredPublicWifiCfg.profile)
        assertTrue(meteredPublicWifiCfg.requireOuterTls)
        assertEquals(256, meteredPublicWifiCfg.paddingBucketBytes)
    }

    @Test
    fun mobileSharePolicyNetworkGuardsEnforceDefaultClosedBatteryMeteredSsrfAndEmergencyStop() {
        // Default policy blocks all network-sharing routes
        val defaultPolicy = MobileSharePolicy()
        assertFalse(defaultPolicy.allowLoopbackTunnel)
        assertFalse(defaultPolicy.allowInternetProxy)
        assertFalse(defaultPolicy.allowProxyOnBattery)
        assertFalse(defaultPolicy.allowProxyOnMetered)
        assertFalse(defaultPolicy.allowVpnExit)
        assertEquals(25_000, defaultPolicy.maxProxyBitrateKbps)
        assertEquals(64, defaultPolicy.maxConcurrentNetStreams)
        assertEquals(listOf(80, 443), defaultPolicy.allowedProxyPorts)
        assertFalse(
            defaultPolicy.evaluateNetworkShare(
                NetworkShareContext(NetworkRouteKind.InternetProxy, targetPort = 443, targetHostOrIp = "93.184.216.34")
            ).allowed
        )

        val openProxy = MobileSharePolicy(
            listenerEnabled = true,
            enabledScopes = setOf("observe", "net_internet_proxy", "net_tunnel_loopback", "net_lan_forward"),
            allowLoopbackTunnel = true,
            allowedTunnelPorts = listOf(8080),
            allowedLanTargets = listOf("192.168.1.0/24:9100"),
            allowInternetProxy = true,
            allowProxyOnBattery = false,
            allowProxyOnMetered = false,
            maxConcurrentNetStreams = 2,
            allowedProxyPorts = listOf(80, 443),
        )

        // Valid charging unmetered public HTTPS proxy request passes
        assertTrue(
            openProxy.evaluateNetworkShare(
                NetworkShareContext(
                    routeKind = NetworkRouteKind.InternetProxy,
                    targetPort = 443,
                    targetHostOrIp = "93.184.216.34",
                    isCharging = true,
                    isMeteredNetwork = false,
                    peerScopes = setOf("net_internet_proxy"),
                )
            ).allowed
        )

        // Battery, metered, emergency stop, SSRF, disallowed port, and stream cap all fail closed
        assertFalse(
            openProxy.evaluateNetworkShare(
                NetworkShareContext(NetworkRouteKind.InternetProxy, targetPort = 443, targetHostOrIp = "93.184.216.34", isCharging = false, batteryPercent = 90)
            ).allowed
        )
        assertFalse(
            openProxy.evaluateNetworkShare(
                NetworkShareContext(NetworkRouteKind.InternetProxy, targetPort = 443, targetHostOrIp = "93.184.216.34", isCharging = true, isMeteredNetwork = true)
            ).allowed
        )
        assertFalse(
            openProxy.evaluateNetworkShare(
                NetworkShareContext(NetworkRouteKind.InternetProxy, targetPort = 443, targetHostOrIp = "93.184.216.34", emergencyStopped = true)
            ).allowed
        )
        assertFalse(
            openProxy.evaluateNetworkShare(
                NetworkShareContext(NetworkRouteKind.InternetProxy, targetPort = 443, targetHostOrIp = "169.254.169.254")
            ).allowed
        )
        assertFalse(
            openProxy.evaluateNetworkShare(
                NetworkShareContext(NetworkRouteKind.InternetProxy, targetPort = 22, targetHostOrIp = "93.184.216.34")
            ).allowed
        )
        assertFalse(
            openProxy.evaluateNetworkShare(
                NetworkShareContext(NetworkRouteKind.InternetProxy, targetPort = 443, targetHostOrIp = "93.184.216.34", activeNetStreams = 2)
            ).allowed
        )

        // Loopback & LAN guards
        assertTrue(openProxy.evaluateNetworkShare(NetworkShareContext(NetworkRouteKind.Loopback, targetPort = 8080)).allowed)
        assertFalse(openProxy.evaluateNetworkShare(NetworkShareContext(NetworkRouteKind.Loopback, targetPort = 22)).allowed)
        assertTrue(openProxy.evaluateNetworkShare(NetworkShareContext(NetworkRouteKind.LanForward, targetPort = 9100, targetHostOrIp = "192.168.1.50")).allowed)
        assertFalse(openProxy.evaluateNetworkShare(NetworkShareContext(NetworkRouteKind.LanForward, targetPort = 9100, targetHostOrIp = "10.0.0.5")).allowed)
        // Missing both targetHostOrIp and lanTargetMatched must fail closed on LAN forwarding
        assertFalse(openProxy.evaluateNetworkShare(NetworkShareContext(NetworkRouteKind.LanForward)).allowed)
    }

    @Test
    fun muxFrameNetControlAndProxyHandlersRoundTripAndMatchPhpVectors() {
        val dec = Base64.getDecoder()

        // Exact PHP RMX1 binary interop vectors (13-byte header)
        val dataFrame = MuxFrame.data(7L, "hello".toByteArray(StandardCharsets.US_ASCII))
        assertArrayEquals(dec.decode("Uk1YMQAAAAcCAAAABWhlbGxv"), dataFrame.encode())

        val wuFrame = MuxFrame.windowUpdate(7L, 32_768L)
        assertArrayEquals(dec.decode("Uk1YMQAAAAcEAACAAA=="), wuFrame.encode())

        // Chunked streaming drain of multiple RMX1 frames
        val wire = MuxFrame.syn(1L).encode() + dataFrame.encode() + wuFrame.encode() + MuxFrame.fin(7L).encode()
        val buf = ByteArrayOutputStream()
        val decoded = mutableListOf<MuxFrame>()
        var offset = 0
        while (offset < wire.size) {
            val end = minOf(wire.size, offset + 5)
            buf.write(wire, offset, end - offset)
            decoded.addAll(MuxFrame.drain(buf))
            offset = end
        }
        assertEquals(0, buf.size())
        assertEquals(4, decoded.size)
        assertTrue(decoded[0].hasFlag(MuxFrame.FLAG_SYN))
        assertEquals("hello", String(decoded[1].payload, StandardCharsets.US_ASCII))
        assertEquals(32_768L, decoded[2].lengthOrWindow)
        assertTrue(decoded[3].hasFlag(MuxFrame.FLAG_FIN))

        // RM01 net.open / net.ready / net.error / keepalive / rekey / mux round-trip matching PHP NetControlFrame
        val codec = FrameCodec()
        val openFrame = NetControlCodec.buildNetOpen(
            NetOpenRequest(routeKind = NetworkRouteKind.InternetProxy, host = "example.com", port = 443)
        )
        assertEquals("internet_proxy", openFrame.header.getString("kind"))
        assertEquals("example.com", openFrame.header.getString("host"))
        assertEquals(443, openFrame.header.getInt("port"))
        val parsedOpen = NetControlCodec.parseNetOpen(codec.decodeSingle(codec.encode(openFrame)))
        assertEquals(NetworkRouteKind.InternetProxy, parsedOpen.routeKind)
        assertEquals("example.com", parsedOpen.host)
        assertEquals(443, parsedOpen.port)

        // Named route_id open allows port=0 and empty host (resolved on peer)
        val routeOpen = NetControlCodec.buildNetOpen(
            NetOpenRequest(routeKind = NetworkRouteKind.LanForward, routeId = "printer-mock")
        )
        val parsedRouteOpen = NetControlCodec.parseNetOpen(codec.decodeSingle(codec.encode(routeOpen)))
        assertEquals("printer-mock", parsedRouteOpen.routeId)
        assertEquals(0, parsedRouteOpen.port)

        val readyFrame = NetControlCodec.buildNetReady(NetReadyResponse(routeId = "printer-mock"))
        val parsedReady = NetControlCodec.parseNetReady(codec.decodeSingle(codec.encode(readyFrame)))
        assertEquals("printer-mock", parsedReady.routeId)

        val errFrame = NetControlCodec.buildNetError("ssrf_blocked", "Blocked 192.168.1.99")
        val parsedErr = NetControlCodec.parseNetError(codec.decodeSingle(codec.encode(errFrame)))
        assertEquals("ssrf_blocked", parsedErr.code)
        assertFalse(parsedErr.error.contains("192.168.1.99"))

        // Session maintenance frames match PHP NetControlFrame op names
        val kaFrame = codec.decodeSingle(codec.encode(NetControlCodec.buildKeepalive(42L)))
        assertEquals("net.keepalive", kaFrame.header.getString("op"))
        assertEquals(42L, kaFrame.header.getLong("seq"))
        val kaAck = codec.decodeSingle(codec.encode(NetControlCodec.buildKeepaliveAck(42L)))
        assertEquals("net.keepalive_ack", kaAck.header.getString("op"))
        val rkFrame = codec.decodeSingle(codec.encode(NetControlCodec.buildRekey(2)))
        assertEquals("net.rekey", rkFrame.header.getString("op"))
        assertEquals(2, rkFrame.header.getInt("epoch"))
        val rkAck = codec.decodeSingle(codec.encode(NetControlCodec.buildRekeyAck(2)))
        assertEquals("net.rekey_ack", rkAck.header.getString("op"))
        val muxWrap = codec.decodeSingle(codec.encode(NetControlCodec.buildMuxData(dataFrame.encode())))
        assertEquals("net.mux", muxWrap.header.getString("op"))
        assertEquals(dataFrame, MuxFrame.decodeSingle(muxWrap.payload))

        // Loopback-only guard
        LoopbackBindGuard.requireLoopbackBindHost("127.0.0.1")
        try {
            LoopbackBindGuard.requireLoopbackBindHost("0.0.0.0")
            fail("Non-loopback bind host must be rejected")
        } catch (_: IllegalArgumentException) {
        }

        // SOCKS5 greeting & CONNECT framing (domain + IPv4 + unsupported command rejection)
        val greeting = Socks5Codec.parseGreeting(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        assertTrue(greeting.supportsNoAuth())
        assertArrayEquals(byteArrayOf(0x05, 0x00), Socks5Codec.encodeMethodSelection(Socks5Codec.AUTH_NO_AUTH))

        val hostBytes = "example.com".toByteArray(StandardCharsets.US_ASCII)
        val domainReq = byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()) + hostBytes + byteArrayOf(0x01, 0xBB.toByte())
        val parsedSocks = Socks5Codec.parseConnectRequest(domainReq)
        assertEquals("example.com", parsedSocks.host)
        assertEquals(443, parsedSocks.port)

        val reply = Socks5Codec.encodeConnectReply(Socks5Codec.REPLY_SUCCEEDED, "127.0.0.1", 1080)
        assertEquals(10, reply.size)
        assertEquals(0x05.toByte(), reply[0])
        assertEquals(0x00.toByte(), reply[1])

        try {
            Socks5Codec.parseConnectRequest(byteArrayOf(0x05, 0x02, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50))
            fail("SOCKS5 BIND command must be rejected")
        } catch (e: Socks5ProtocolException) {
            assertEquals(Socks5Codec.REPLY_COMMAND_NOT_SUPPORTED, e.replyCode)
        }

        // HTTP CONNECT framing (IPv4/domain, bracketed IPv6, trailing bytes, non-CONNECT rejection)
        val httpReq = HttpConnectCodec.parseRequest(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nEARLY".toByteArray(StandardCharsets.US_ASCII)
        )
        assertEquals("example.com", httpReq.host)
        assertEquals(443, httpReq.port)
        assertEquals("EARLY", String(httpReq.trailingBytes, StandardCharsets.US_ASCII))

        val v6Req = HttpConnectCodec.parseRequest(
            "CONNECT [2606:4700:4700::1111]:443 HTTP/1.1\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)
        )
        assertEquals("2606:4700:4700::1111", v6Req.host)
        assertEquals(443, v6Req.port)

        val httpResp = String(HttpConnectCodec.encodeResponse(200, "Connection Established"), StandardCharsets.US_ASCII)
        assertEquals("HTTP/1.1 200 Connection Established\r\n\r\n", httpResp)

        try {
            HttpConnectCodec.parseRequest("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            fail("Non-CONNECT HTTP method must be rejected")
        } catch (_: IllegalArgumentException) {
        }

        // Phase 2 VPN seam and public-safe DTO round-trips
        val vpnBridge = NoOpAndroidVpnBridge()
        assertFalse(vpnBridge.isSupported())
        assertFalse(vpnBridge.startTunnel(VpnTunnelConfig("10.200.0.2/32", listOf("1.1.1.1")), "peer_exit"))
        assertFalse(vpnBridge.state().running)

        val exitDesc = NetworkExitDescriptor(
            peerId = "peer_exit_1",
            internetProxyEnabled = true,
            supportedCiphers = listOf(CipherSuite.Aes256Gcm, CipherSuite.XChaCha20Poly1305),
            supportedPaths = listOf(NetworkPathKind.DirectLanTcp, NetworkPathKind.TlsTcp),
            defaultProfile = TrafficProfile.PublicWifi,
        )
        assertEquals(exitDesc, NetworkExitDescriptor.fromJson(exitDesc.toJson()))

        val routeDesc = NetworkRouteDescriptor("rt-1", "Office Printer 192.168.1.50", NetworkRouteKind.LanForward, "tcp", 9100)
        val routeJson = routeDesc.toJson()
        assertFalse(routeJson.getString("display_name").contains("192.168.1.50"))
        assertEquals(NetworkRouteKind.LanForward, NetworkRouteDescriptor.fromJson(routeJson).kind)

        val tunDesc = NetworkTunnelDescriptor(
            tunnelId = "tun-1",
            kind = NetworkRouteKind.InternetProxy,
            localPort = 1080,
            remotePeerId = "peer_exit_1",
            proxyProtocol = ProxyProtocol.Socks5,
            cipherSuite = CipherSuite.Aes256Gcm,
            trafficProfile = TrafficProfile.PublicWifi,
            activePathKind = NetworkPathKind.TlsTcp,
        )
        assertEquals(tunDesc, NetworkTunnelDescriptor.fromJson(tunDesc.toJson()))
        assertNotNull(PrivacySanitizer.sanitizeJson(tunDesc.toJson()))
    }
}
