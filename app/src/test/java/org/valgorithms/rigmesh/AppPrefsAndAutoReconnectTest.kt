package org.valgorithms.rigmesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.valgorithms.rigmesh.security.AndroidAppPrefs
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.DiscoveryPolicy
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.wan.AutoReconnectBackoff
import org.valgorithms.rigmesh.wan.DiscoveredLanPeer
import org.valgorithms.rigmesh.wan.LanPairingClient
import org.valgorithms.rigmesh.wan.LanPairingCrypto
import org.valgorithms.rigmesh.wan.LanPairingResponder
import java.nio.file.Files
import java.util.Base64

class AppPrefsAndAutoReconnectTest {

    @Test
    fun discoveryPolicyParsesWireValuesSafely() {
        assertEquals(DiscoveryPolicy.OFF, DiscoveryPolicy.fromWire("off"))
        assertEquals(DiscoveryPolicy.OFF, DiscoveryPolicy.fromWire(" OFF "))
        assertEquals(DiscoveryPolicy.PAIRED_ONLY, DiscoveryPolicy.fromWire("paired_only"))
        assertEquals(DiscoveryPolicy.LAN_ALL, DiscoveryPolicy.fromWire("lan_all"))
        assertEquals(DiscoveryPolicy.LAN_ALL, DiscoveryPolicy.fromWire("all"))
        assertEquals(DiscoveryPolicy.LAN_ALL, DiscoveryPolicy.fromWire("unknown"))
        assertEquals(DiscoveryPolicy.LAN_ALL, DiscoveryPolicy.fromWire(null))
    }

    @Test
    fun persistentNodeStoreRoundTripsAppPrefsAndPreservesLastHost() {
        val dir = Files.createTempDirectory("rigmesh-app-prefs-").toFile()
        try {
            val store = PersistentNodeStore(dir)
            val defaults = store.loadAppPrefs()
            assertEquals(DiscoveryPolicy.LAN_ALL, defaults.discoveryPolicy)
            assertTrue(defaults.autoRefreshLanEndpoints)
            assertFalse(defaults.autoReconnectEnabled)
            assertEquals("", defaults.autoReconnectPeerId)
            assertEquals("", defaults.lastConnectedPeerId)
            assertFalse(defaults.rememberedWorkerEnabled)
            assertFalse(defaults.startHostOnBoot)
            assertFalse(defaults.unattendedRemoteControl)
            assertFalse(defaults.keepScreenAwakeWhileHosting)
            assertEquals("fit", defaults.preferredScaleMode)

            val longId = "p".repeat(80)
            val saved = store.updateAppPrefs {
                it.copy(
                    discoveryPolicy = DiscoveryPolicy.PAIRED_ONLY,
                    autoRefreshLanEndpoints = false,
                    autoReconnectEnabled = true,
                    autoReconnectPeerId = "  $longId  ",
                    lastConnectedPeerId = "peer_last",
                    rememberedWorkerEnabled = true,
                    startHostOnBoot = true,
                    unattendedRemoteControl = true,
                    keepScreenAwakeWhileHosting = true,
                    preferredScaleMode = "FILL",
                )
            }
            val loaded = store.loadAppPrefs()
            assertEquals(DiscoveryPolicy.PAIRED_ONLY, loaded.discoveryPolicy)
            assertFalse(loaded.autoRefreshLanEndpoints)
            assertTrue(loaded.autoReconnectEnabled)
            assertEquals(64, loaded.autoReconnectPeerId.length)
            assertEquals("peer_last", loaded.lastConnectedPeerId)
            assertTrue(loaded.rememberedWorkerEnabled)
            assertTrue(loaded.startHostOnBoot)
            assertTrue(loaded.unattendedRemoteControl)
            assertTrue(loaded.keepScreenAwakeWhileHosting)
            assertEquals("fill", loaded.preferredScaleMode)
            assertEquals(saved.discoveryPolicy, loaded.discoveryPolicy)

            store.savePeerEndpoint("peer_a", "192.0.2.10:45120", updateLastHost = true)
            assertEquals("192.0.2.10:45120", store.loadLastHostEndpoint())
            store.savePeerEndpoint("peer_b", "192.0.2.20:45120", updateLastHost = false)
            assertEquals("192.0.2.10:45120", store.loadLastHostEndpoint())
            assertEquals("192.0.2.20:45120", store.loadPeerEndpoints()["peer_b"])
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun lanPairingResponderEnforcesDiscoveryPoliciesAndOpenPinOverride() {
        val hostId = DeviceIdentity.generate()
        val pairedId = DeviceIdentity.generate()
        val strangerId = DeviceIdentity.generate()
        val trust = TrustStore()
        trust.trust(TrustedPeer(pairedId.peerId, pairedId.publicKey, "paired-pc", setOf("observe")))

        var policy = DiscoveryPolicy.LAN_ALL
        val responder = LanPairingResponder(
            identity = hostId,
            trustStoreProvider = { trust },
            label = "android-phone",
            osEnv = "android",
            servicePortProvider = { 45120 },
            discoveryPolicyProvider = { policy },
        )

        fun probe(from: DeviceIdentity): ByteArray = LanPairingCrypto.encodePacket(
            LanPairingCrypto.buildDiscoverProbe(
                identity = from,
                label = "probe-node",
                osEnv = "windows",
                nonceB64 = Base64.getEncoder().encodeToString(ByteArray(16) { 7 }),
                servicePort = 45120,
            ),
        )

        val pairedProbe = probe(pairedId)
        val strangerProbe = probe(strangerId)

        assertNotNull(responder.handlePacket(pairedProbe, pairedProbe.size))
        assertNotNull(responder.handlePacket(strangerProbe, strangerProbe.size))

        policy = DiscoveryPolicy.PAIRED_ONLY
        assertNotNull(responder.handlePacket(pairedProbe, pairedProbe.size))
        assertNull(responder.handlePacket(strangerProbe, strangerProbe.size))

        trust.trust(TrustedPeer(pairedId.peerId, pairedId.publicKey, "paired-pc", setOf("observe"), revoked = true))
        assertNull(responder.handlePacket(pairedProbe, pairedProbe.size))

        policy = DiscoveryPolicy.OFF
        assertNull(responder.handlePacket(strangerProbe, strangerProbe.size))

        // Open PIN window overrides OFF and PAIRED_ONLY so new devices can pair.
        responder.openPairingWindow(pin = "123456", ttlSeconds = 300)
        val openReply = responder.handlePacket(strangerProbe, strangerProbe.size)
        assertNotNull(openReply)
        val decoded = LanPairingCrypto.decodePacket(openReply!!, openReply.size)
        assertNotNull(decoded)
        assertTrue(decoded!!.optBoolean("pairing_open", false))
        responder.close()
    }

    @Test
    fun refreshPairedEndpointsUpdatesOnlyVerifiedTrustedPeers() {
        val dir = Files.createTempDirectory("rigmesh-refresh-ep-").toFile()
        try {
            val store = PersistentNodeStore(dir)
            val trustedId = DeviceIdentity.generate()
            val revokedId = DeviceIdentity.generate()
            val untrustedId = DeviceIdentity.generate()

            val trust = TrustStore()
            trust.trust(TrustedPeer(trustedId.peerId, trustedId.publicKey, "trusted-pc", setOf("observe")))
            trust.trust(TrustedPeer(revokedId.peerId, revokedId.publicKey, "revoked-pc", setOf("observe"), revoked = true))
            store.saveTrustStore(trust)
            store.savePeerEndpoint(trustedId.peerId, "192.0.2.10:45120", updateLastHost = true)
            store.updateAppPrefs { it.copy(lastConnectedPeerId = trustedId.peerId) }

            val discovered = listOf(
                DiscoveredLanPeer(
                    peerId = trustedId.peerId,
                    publicKey = trustedId.publicKey,
                    label = "trusted-pc",
                    osEnv = "windows",
                    hostIp = "192.0.2.44",
                    servicePort = 45129,
                    discoveryPort = 45121,
                    pairingOpen = false,
                    pairingExpiresInSec = 0,
                ),
                // Mismatched key must be ignored.
                DiscoveredLanPeer(
                    peerId = trustedId.peerId,
                    publicKey = untrustedId.publicKey,
                    label = "spoof-pc",
                    osEnv = "windows",
                    hostIp = "192.0.2.99",
                    servicePort = 45120,
                    discoveryPort = 45121,
                    pairingOpen = false,
                    pairingExpiresInSec = 0,
                ),
                DiscoveredLanPeer(
                    peerId = revokedId.peerId,
                    publicKey = revokedId.publicKey,
                    label = "revoked-pc",
                    osEnv = "windows",
                    hostIp = "192.0.2.55",
                    servicePort = 45120,
                    discoveryPort = 45121,
                    pairingOpen = false,
                    pairingExpiresInSec = 0,
                ),
                DiscoveredLanPeer(
                    peerId = untrustedId.peerId,
                    publicKey = untrustedId.publicKey,
                    label = "unknown-pc",
                    osEnv = "windows",
                    hostIp = "192.0.2.66",
                    servicePort = 45120,
                    discoveryPort = 45121,
                    pairingOpen = false,
                    pairingExpiresInSec = 0,
                ),
            )

            assertEquals(1, LanPairingClient.refreshPairedEndpoints(store, discovered))
            assertEquals("192.0.2.44:45129", store.loadPeerEndpoints()[trustedId.peerId])
            assertEquals("192.0.2.44:45129", store.loadLastHostEndpoint())
            assertNull(store.loadPeerEndpoints()[revokedId.peerId])
            assertNull(store.loadPeerEndpoints()[untrustedId.peerId])

            assertEquals(0, LanPairingClient.refreshPairedEndpoints(store, listOf(discovered.first())))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun autoReconnectBackoffAndTargetResolution() {
        val backoff = AutoReconnectBackoff()
        assertEquals(2_000L, backoff.nextDelayMs())
        assertEquals(4_000L, backoff.nextDelayMs())
        assertEquals(8_000L, backoff.nextDelayMs())
        assertEquals(15_000L, backoff.nextDelayMs())
        assertEquals(30_000L, backoff.nextDelayMs())
        assertEquals(30_000L, backoff.nextDelayMs())
        assertEquals(6, backoff.attemptCount())
        backoff.reset()
        assertEquals(0, backoff.attemptCount())
        assertEquals(2_000L, backoff.nextDelayMs())

        val preferred = DeviceIdentity.generate()
        val last = DeviceIdentity.generate()
        val revoked = DeviceIdentity.generate()
        val trust = TrustStore()
        trust.trust(TrustedPeer(preferred.peerId, preferred.publicKey, "pref", setOf("stream_view")))
        trust.trust(TrustedPeer(last.peerId, last.publicKey, "last", setOf("stream_view")))
        trust.trust(TrustedPeer(revoked.peerId, revoked.publicKey, "rev", setOf("stream_view"), revoked = true))
        val endpoints = mapOf(
            preferred.peerId to "192.0.2.1:45120",
            last.peerId to "192.0.2.2:45120",
            revoked.peerId to "192.0.2.3:45120",
        )

        assertEquals(
            preferred.peerId,
            AutoReconnectBackoff.resolveTargetPeerId(
                AndroidAppPrefs(autoReconnectPeerId = preferred.peerId, lastConnectedPeerId = last.peerId),
                trust,
                endpoints,
            ),
        )
        assertEquals(
            last.peerId,
            AutoReconnectBackoff.resolveTargetPeerId(
                AndroidAppPrefs(autoReconnectPeerId = revoked.peerId, lastConnectedPeerId = last.peerId),
                trust,
                endpoints,
            ),
        )
        assertEquals(
            last.peerId,
            AutoReconnectBackoff.resolveTargetPeerId(
                AndroidAppPrefs(autoReconnectPeerId = "", lastConnectedPeerId = last.peerId),
                trust,
                endpoints,
            ),
        )
        assertNull(
            AutoReconnectBackoff.resolveTargetPeerId(
                AndroidAppPrefs(autoReconnectPeerId = revoked.peerId, lastConnectedPeerId = "missing"),
                trust,
                endpoints,
            ),
        )
    }
}
