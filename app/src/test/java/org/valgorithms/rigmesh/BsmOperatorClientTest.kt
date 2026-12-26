package org.valgorithms.rigmesh

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.valgorithms.rigmesh.bsm.BsmAction
import org.valgorithms.rigmesh.bsm.BsmOperatorClient
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient

class BsmOperatorClientTest {

    @Test
    fun helloParsesCapabilitiesAndSanitizesSensitiveFields() {
        val seenFrames = mutableListOf<Frame>()
        val client = BsmOperatorClient { frame ->
            seenFrames.add(frame)
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put("protocol", "rm01")
                    .put("version", "1.4.0")
                    .put("capabilities", JSONArray().put("panel").put("metrics").put("estop"))
                    .put("discord_token", "synthetic-token-000")
                    .put("config_path", "/etc/bsm/secret.conf")
                    .put("ssid", "SampleNet")
                    .put("provenance", "simulated")
            )
        }

        val res = client.hello()
        assertEquals(1, seenFrames.size)
        assertEquals("bsm.hello", seenFrames[0].header.getString("op"))
        assertTrue(res.ok)
        assertEquals("rm01", res.protocol)
        assertEquals("1.4.0", res.serverVersion)
        assertEquals(listOf("panel", "metrics", "estop"), res.capabilities)
        assertEquals("simulated", res.provenance)
        assertNull(res.error)
    }

    @Test
    fun helloDefaultsMissingProvenanceToUntested() {
        val client = BsmOperatorClient {
            Frame(JSONObject().put("ok", true).put("version", "0.9.0"))
        }
        val res = client.hello()
        assertTrue(res.ok)
        assertEquals("untested", res.provenance)
    }

    @Test
    fun panelSnapshotParsesRegionsHeadroomNullFreeCoresAndRedactsLeaks() {
        var sentOp = ""
        var sentPeerId: String? = null
        val client = BsmOperatorClient { frame ->
            sentOp = frame.header.getString("op")
            sentPeerId = frame.header.optString("peer_id", null)
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put("wan_ready", true)
                    .put("tunnels_active", 2)
                    .put("provenance", "wsl2")
                    .put(
                        "host_metrics",
                        JSONObject()
                            .put("logical_cores", 8)
                            .put("free_cores", JSONObject.NULL)
                            .put("free_memory_mb", 6144)
                            .put("total_memory_mb", 16384)
                            .put("free_disk_mb", 42000)
                    )
                    .put(
                        "regions",
                        JSONArray()
                            .put(
                                JSONObject()
                                    .put("region_id", "civ13.eu-1")
                                    .put("display_name", "EU Main 203.0.113.10 token=abc123")
                                    .put("state", "running")
                                    .put("players", 14)
                                    .put("provenance", "measured")
                            )
                            .put(
                                JSONObject()
                                    .put("region_id", "tdm_na-02")
                                    .put("display_name", "NA TDM /home/sample_user/dmb")
                                    .put("state", "stopped")
                                    .put("players", JSONObject.NULL)
                            )
                            .put(
                                JSONObject()
                                    .put("region_id", "../bad-region")
                                    .put("display_name", "Should be dropped")
                                    .put("state", "running")
                            )
                    )
            )
        }

        val snap = client.panelSnapshot(peerId = "peer_alpha01")
        assertEquals("bsm.panel.snapshot", sentOp)
        assertEquals("peer_alpha01", sentPeerId)
        assertTrue(snap.ok)
        assertTrue(snap.wanReady)
        assertEquals(2, snap.tunnelsActive)
        assertEquals("wsl2", snap.provenance)

        assertEquals(8, snap.hostMetrics.logicalCores)
        assertNull(snap.hostMetrics.freeCores)
        assertEquals(6144L, snap.hostMetrics.freeMemoryMb)
        assertEquals(16384L, snap.hostMetrics.totalMemoryMb)
        assertEquals(42000L, snap.hostMetrics.freeDiskMb)
        assertEquals("wsl2", snap.hostMetrics.provenance)
        assertTrue(snap.hostMetrics.formatSummary().contains("?/8 free"))
        assertTrue(snap.hostMetrics.formatSummary().contains("[wsl2]"))

        assertEquals(2, snap.regions.size)
        val first = snap.regions[0]
        assertEquals("civ13.eu-1", first.regionId)
        assertFalse(first.displayName.contains("203.0.113.10"))
        assertFalse(first.displayName.contains("abc123"))
        assertEquals("running", first.state)
        assertEquals(14, first.players)
        assertEquals("measured", first.provenance)

        val second = snap.regions[1]
        assertEquals("tdm_na-02", second.regionId)
        assertFalse(second.displayName.contains("sample_user"))
        assertFalse(second.displayName.contains("/home/"))
        assertEquals("stopped", second.state)
        assertNull(second.players)
        assertEquals("wsl2", second.provenance)
    }

    @Test
    fun panelSnapshotSupportsNestedSnapshotEnvelopeAndUnknownProvenanceFallback() {
        val client = BsmOperatorClient {
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put(
                        "snapshot",
                        JSONObject()
                            .put("wan_ready", false)
                            .put("tunnels_active", 0)
                            .put("provenance", "mystery-source")
                            .put(
                                "host_metrics",
                                JSONObject()
                                    .put("logical_cores", 4)
                                    .put("free_cores", 2.5)
                            )
                            .put("regions", JSONArray())
                    )
            )
        }

        val snap = client.panelSnapshot()
        assertTrue(snap.ok)
        assertFalse(snap.wanReady)
        assertEquals(0, snap.tunnelsActive)
        assertEquals("untested", snap.provenance)
        assertEquals(4, snap.hostMetrics.logicalCores)
        assertEquals(2.5, snap.hostMetrics.freeCores!!, 0.0001)
        assertNull(snap.hostMetrics.freeMemoryMb)
    }

    @Test
    fun metricsHandlesMissingNullInvalidFreeCoresAndHonestProvenance() {
        val missingClient = BsmOperatorClient {
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put("logical_cores", 12)
                    .put("free_memory_mb", 8192)
                    .put("total_memory_mb", 32768)
                    .put("free_disk_mb", 102400)
                    .put("provenance", "measured")
            )
        }
        val missing = missingClient.metrics()
        assertTrue(missing.ok)
        assertEquals(12, missing.logicalCores)
        assertNull(missing.freeCores)
        assertEquals("measured", missing.provenance)

        val badFreeCoresClient = BsmOperatorClient {
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put("logical_cores", 8)
                    .put("free_cores", -1.5)
                    .put("provenance", "simulated")
            )
        }
        val bad = badFreeCoresClient.metrics()
        assertNull(bad.freeCores)
        assertEquals("simulated", bad.provenance)

        val errorClient = BsmOperatorClient {
            Frame(
                JSONObject()
                    .put("ok", false)
                    .put("error", "metrics denied for 203.0.113.10 Bearer secret123")
                    .put("provenance", "untested")
            )
        }
        val err = errorClient.metrics()
        assertFalse(err.ok)
        assertNotNull(err.error)
        assertFalse(err.error!!.contains("203.0.113.10"))
        assertFalse(err.error!!.contains("secret123"))
        assertTrue(err.formatSummary().contains("Headroom unavailable"))
    }

    @Test
    fun regionActionEnforcesAllowlistValidatesRegionIdAndHandlesOkFalse() {
        val seen = mutableListOf<JSONObject>()
        val client = BsmOperatorClient { frame ->
            seen.add(frame.header)
            val regionId = frame.header.getString("region_id")
            val action = frame.header.getString("action")
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put("region_id", regionId)
                    .put("action", action)
                    .put("status", "accepted")
                    .put("message", "queued $action on $regionId")
                    .put("provenance", "simulated")
            )
        }

        val expectedActions = listOf(
            BsmAction.START to "start",
            BsmAction.STOP to "stop",
            BsmAction.RESTART to "restart",
            BsmAction.WAKE to "wake",
        )
        val receiptRegex = Regex("^[A-Za-z0-9._-]{8,64}$")
        for ((action, wire) in expectedActions) {
            val needsConfirm = action == BsmAction.STOP || action == BsmAction.RESTART
            val res = client.regionAction("CIV13_EU-1", action, peerId = "peer_01", confirmed = needsConfirm)
            assertTrue(res.ok)
            assertEquals("bsm.panel.action", res.op)
            assertEquals("civ13_eu-1", res.regionId)
            assertEquals(wire, res.action)
            assertEquals("accepted", res.status)
            assertEquals("simulated", res.provenance)
        }
        assertEquals(4, seen.size)
        assertEquals(listOf("start", "stop", "restart", "wake"), seen.map { it.getString("action") })
        assertEquals("peer_01", seen[0].getString("peer_id"))
        // stop (index 1) and restart (index 2) must carry strict boolean confirmed: true + valid receipt_id
        for (idx in listOf(1, 2)) {
            assertTrue(seen[idx].get("confirmed") is Boolean)
            assertEquals(true, seen[idx].get("confirmed"))
            assertTrue(receiptRegex.matches(seen[idx].getString("receipt_id")))
        }

        // Unconfirmed stop/restart must fail before transport call
        val preRejectCount = seen.size
        for (unconfirmedAction in listOf(BsmAction.STOP, BsmAction.RESTART)) {
            try {
                client.regionAction("civ13_eu-1", unconfirmedAction, confirmed = false)
                fail("Unconfirmed ${unconfirmedAction.wireValue} must be rejected")
            } catch (_: IllegalArgumentException) {
            }
        }
        assertEquals(preRejectCount, seen.size)

        assertEquals(BsmAction.WAKE, BsmAction.fromWire("WAKE"))
        try {
            BsmAction.fromWire("delete")
            fail("Disallowed action must throw IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
        }

        val invalidRegionIds = listOf(
            "",
            "   ",
            "../escape",
            "..",
            "-starts-with-dash",
            "has.dot",
            "region with spaces",
            "civ13;drop",
            "civ13\nfoo",
            "a".repeat(33),
        )
        val countBefore = seen.size
        for (badId in invalidRegionIds) {
            try {
                client.regionAction(badId, BsmAction.START)
                fail("Invalid region_id '$badId' must be rejected")
            } catch (_: IllegalArgumentException) {
            }
        }
        assertEquals(countBefore, seen.size)

        // Max-length boundary (32 chars) is allowed
        val maxId = "a".repeat(32)
        assertTrue(client.regionAction(maxId, BsmAction.WAKE).ok)

        // Invalid peer_id rejected before transport call
        try {
            client.panelSnapshot(peerId = "bad peer!")
            fail("Invalid peer_id must be rejected")
        } catch (_: IllegalArgumentException) {
        }

        // Server ok: false response handled cleanly and sanitized
        val failClient = BsmOperatorClient {
            Frame(
                JSONObject()
                    .put("ok", false)
                    .put("error", "denied on C:\\Users\\sample_user\\cfg password=synthetic")
                    .put("provenance", "measured")
            )
        }
        val failed = failClient.regionAction("civ13-main", BsmAction.STOP, confirmed = true)
        assertFalse(failed.ok)
        assertEquals("civ13-main", failed.regionId)
        assertEquals("stop", failed.action)
        assertEquals("error", failed.status)
        assertNotNull(failed.error)
        assertFalse(failed.error!!.contains("sample_user"))
        assertFalse(failed.error!!.contains("synthetic"))
        assertEquals("measured", failed.provenance)
    }

    @Test
    fun estopSendsExpectedOpAndHandlesSuccessAndFailure() {
        var sentHeader = JSONObject()
        val receiptRegex = Regex("^[A-Za-z0-9._-]{8,64}$")
        val okClient = BsmOperatorClient { frame ->
            sentHeader = frame.header
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put("status", "halted")
                    .put("message", "All regions signaled to stop.")
                    .put("provenance", "measured")
            )
        }

        // Unconfirmed estop must be rejected
        try {
            okClient.estop(confirmed = false)
            fail("Unconfirmed estop must be rejected")
        } catch (_: IllegalArgumentException) {
        }

        // Invalid receipt_id must be rejected
        try {
            okClient.estop(confirmed = true, receiptId = "short")
            fail("Invalid receipt_id must be rejected")
        } catch (_: IllegalArgumentException) {
        }

        val longReason = "  " + "r".repeat(250) + "  "
        val okRes = okClient.estop(confirmed = true, reason = longReason)
        assertEquals("bsm.estop", sentHeader.getString("op"))
        assertTrue(sentHeader.get("confirmed") is Boolean)
        assertEquals(true, sentHeader.get("confirmed"))
        assertTrue(receiptRegex.matches(sentHeader.getString("receipt_id")))
        assertEquals(200, sentHeader.getString("reason").length)
        assertTrue(okRes.ok)
        assertEquals("bsm.estop", okRes.op)
        assertEquals("estop", okRes.action)
        assertEquals("halted", okRes.status)
        assertNull(okRes.regionId)
        assertEquals("measured", okRes.provenance)

        val failClient = BsmOperatorClient {
            Frame(
                JSONObject()
                    .put("ok", false)
                    .put("error", "unauthorized from 203.0.113.42")
                    .put("provenance", "measured")
            )
        }
        val failRes = failClient.estop(confirmed = true)
        assertFalse(failRes.ok)
        assertEquals("error", failRes.status)
        assertFalse(failRes.error!!.contains("203.0.113.42"))
    }

    @Test
    fun panelSnapshotReadsRunFieldAndFractionalDoubleMbHeadroom() {
        val client = BsmOperatorClient {
            Frame(
                JSONObject()
                    .put("ok", true)
                    .put("provenance", "measured")
                    .put(
                        "host_metrics",
                        JSONObject()
                            .put("logical_cores", 16)
                            .put("free_cores", 11.5)
                            .put("free_memory_mb", 12345.6)
                            .put("total_memory_mb", 32768.2)
                            .put("free_disk_mb", "98765.4")
                    )
                    .put(
                        "regions",
                        JSONArray()
                            .put(
                                JSONObject()
                                    .put("region_id", "civ13-run-only")
                                    .put("display_name", "Run Field Only")
                                    .put("run", "running")
                            )
                            .put(
                                JSONObject()
                                    .put("region_id", "civ13-state-wins")
                                    .put("state", "stopped")
                                    .put("run", "running")
                            )
                            .put(
                                JSONObject()
                                    .put("region_id", "civ13-status-only")
                                    .put("status", "idle")
                            )
                    )
            )
        }
        val snap = client.panelSnapshot()
        assertEquals(12346L, snap.hostMetrics.freeMemoryMb)
        assertEquals(32768L, snap.hostMetrics.totalMemoryMb)
        assertEquals(98765L, snap.hostMetrics.freeDiskMb)
        assertEquals(3, snap.regions.size)
        assertEquals("running", snap.regions[0].state)
        assertEquals("stopped", snap.regions[1].state)
        assertEquals("idle", snap.regions[2].state)

        // Negative double headroom still fails closed to null
        val negClient = BsmOperatorClient {
            Frame(JSONObject().put("ok", true).put("free_memory_mb", -42.5))
        }
        assertNull(negClient.metrics().freeMemoryMb)
    }

    @Test
    fun responseSanitizerRedactsAllSensitiveKeysPathsAndAddresses() {
        val raw = JSONObject()
            .put("discord_token", "synthetic-token-000")
            .put("api_key", "synthetic-key-000")
            .put("ssid", "SampleWifi")
            .put("bssid", "aa:bb:cc:dd:ee:ff")
            .put("host", "sample-host")
            .put("config_path", "C:/Users/sample_user/bsm.json")
            .put("log_dir", "/var/log/bsm")
            .put("note", "peer 203.0.113.10 mac aa:bb:cc:dd:ee:ff /data/user/0/org.valgorithms.rigmesh/files")

        val clean = BsmOperatorClient.sanitizeResponseHeader(raw)
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("discord_token"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("api_key"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("ssid"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("bssid"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("host"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("config_path"))
        assertEquals(PrivacySanitizer.REDACTED, clean.getString("log_dir"))
        assertFalse(clean.getString("note").contains("203.0.113.10"))
        assertFalse(clean.getString("note").contains("aa:bb:cc:dd:ee:ff"))
        assertFalse(clean.getString("note").contains("org.valgorithms.rigmesh"))
    }

    @Test
    fun encryptedUdpLoopbackRunsAllBsmOpsWithoutCustomCaCert() {
        val serverId = DeviceIdentity.generate()
        val phoneId = DeviceIdentity.generate()
        val trust = TrustStore().apply {
            trust(TrustedPeer(serverId.peerId, serverId.publicKey, "bsm-host"))
            trust(TrustedPeer(phoneId.peerId, phoneId.publicKey, "operator-phone"))
        }

        val server = AndroidUdpLoopbackServer(
            identity = serverId,
            trustStore = trust,
            handler = { req, _ ->
                when (req.header.optString("op")) {
                    "bsm.hello" -> Frame(
                        JSONObject()
                            .put("ok", true)
                            .put("protocol", "rm01")
                            .put("version", "1.0.0")
                            .put("capabilities", JSONArray().put("panel").put("metrics").put("estop"))
                            .put("provenance", "simulated")
                    )
                    "bsm.panel.snapshot" -> Frame(
                        JSONObject()
                            .put("ok", true)
                            .put("wan_ready", true)
                            .put("tunnels_active", 1)
                            .put("provenance", "simulated")
                            .put(
                                "host_metrics",
                                JSONObject()
                                    .put("logical_cores", 8)
                                    .put("free_cores", 5)
                                    .put("free_memory_mb", 8192)
                                    .put("total_memory_mb", 16384)
                                    .put("free_disk_mb", 50000)
                            )
                            .put(
                                "regions",
                                JSONArray().put(
                                    JSONObject()
                                        .put("region_id", "civ13-eu")
                                        .put("display_name", "Civ13 EU")
                                        .put("state", "idle")
                                        .put("players", 0)
                                )
                            )
                    )
                    "bsm.metrics" -> Frame(
                        JSONObject()
                            .put("ok", true)
                            .put("logical_cores", 8)
                            .put("free_cores", 5)
                            .put("provenance", "simulated")
                    )
                    "bsm.panel.action" -> Frame(
                        JSONObject()
                            .put("ok", true)
                            .put("region_id", req.header.getString("region_id"))
                            .put("action", req.header.getString("action"))
                            .put("status", "ok")
                            .put("message", "waking")
                            .put("provenance", "simulated")
                    )
                    "bsm.estop" -> Frame(
                        JSONObject()
                            .put("ok", true)
                            .put("status", "halted")
                            .put("message", "stopped")
                            .put("provenance", "simulated")
                    )
                    else -> Frame(JSONObject().put("ok", false).put("error", "unknown"))
                }
            }
        )

        val port = server.start("127.0.0.1", 0)
        try {
            AndroidUdpTransportClient("127.0.0.1", port, phoneId, trust).use { udp ->
                val client = BsmOperatorClient.fromUdp(udp)
                assertTrue(client.hello().ok)
                val snap = client.panelSnapshot()
                assertTrue(snap.ok)
                assertTrue(snap.wanReady)
                assertEquals(1, snap.regions.size)
                assertEquals("civ13-eu", snap.regions[0].regionId)
                assertEquals(5.0, client.metrics().freeCores!!, 0.0001)
                val wake = client.regionAction("civ13-eu", BsmAction.WAKE)
                assertTrue(wake.ok)
                assertEquals("wake", wake.action)
                val estop = client.estop(confirmed = true)
                assertTrue(estop.ok)
                assertEquals("halted", estop.status)
            }
        } finally {
            server.close()
        }
    }
}
