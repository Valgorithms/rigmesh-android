package org.valgorithms.rigmesh

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.valgorithms.rigmesh.agent.AgentAuditLogger
import org.valgorithms.rigmesh.agent.AgentPolicy
import org.valgorithms.rigmesh.agent.AndroidAgentControlHandler
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.FrameCodec
import org.valgorithms.rigmesh.security.AiAutonomyTier
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.SessionHandshake
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.vgpu.AndroidWorkerServer
import org.valgorithms.rigmesh.wan.LanPairingCrypto
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Socket
import java.nio.file.Files
import java.util.Base64

class AgentControlTest {

    @Test
    fun prefsRoundTripIncludesAgentControlFields() {
        val dir = Files.createTempDirectory("rm_prefs_").toFile()
        try {
            val store = PersistentNodeStore(dir)
            val defaults = store.loadAppPrefs()
            assertEquals(AiAutonomyTier.OFF, defaults.aiAutonomyTier)
            assertFalse(defaults.agentUiTreeEnabled)
            assertFalse(defaults.agentAllowClipboard)
            assertFalse(defaults.agentEmergencyStopped)

            store.updateAppPrefs {
                it.copy(
                    aiAutonomyTier = AiAutonomyTier.OPERATOR,
                    agentUiTreeEnabled = true,
                    agentAllowClipboard = true,
                    agentEmergencyStopped = true,
                )
            }
            val loaded = store.loadAppPrefs()
            assertEquals(AiAutonomyTier.OPERATOR, loaded.aiAutonomyTier)
            assertTrue(loaded.agentUiTreeEnabled)
            assertTrue(loaded.agentAllowClipboard)
            assertTrue(loaded.agentEmergencyStopped)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun policyEnforcesTiersScopesOptInsAndEstopOverride() {
        val ctrlId = DeviceIdentity.generate()
        val ownerPeer = TrustedPeer(
            peerId = ctrlId.peerId,
            publicKey = ctrlId.publicKey,
            label = "aurora",
            scopes = LanPairingCrypto.DEFAULT_HOST_SCOPES.toSet(),
        )
        val obsPeer = TrustedPeer(
            peerId = "peer_obs",
            publicKey = DeviceIdentity.generate().publicKey,
            label = "observer",
            scopes = setOf("observe"),
        )

        // Tier OFF blocks normal ops but permits estop=true.
        assertFalse(AgentPolicy.authorize(ownerPeer, "agent_info", AiAutonomyTier.OFF, false).allowed)
        assertTrue(AgentPolicy.authorize(ownerPeer, "agent_estop", AiAutonomyTier.OFF, false, args = JSONObject().put("stopped", true)).allowed)
        assertFalse(AgentPolicy.authorize(ownerPeer, "agent_estop", AiAutonomyTier.OFF, false, args = JSONObject().put("stopped", false)).allowed)

        // Legacy owner scopes satisfy storage/control compatibility.
        assertTrue(AgentPolicy.authorize(ownerPeer, "agent_file_write", AiAutonomyTier.OPERATOR, false).allowed)
        assertTrue(AgentPolicy.authorize(ownerPeer, "agent_launch_app", AiAutonomyTier.OPERATOR, false).allowed)
        assertTrue(AgentPolicy.authorize(ownerPeer, "agent_keep_awake", AiAutonomyTier.OPERATOR, false).allowed)
        assertFalse(AgentPolicy.authorize(ownerPeer, "agent_keep_awake", AiAutonomyTier.OBSERVE, false).allowed)
        assertFalse(AgentPolicy.authorize(ownerPeer, "agent_keep_awake", AiAutonomyTier.FULL, true).allowed)
        // Observer-only peer is denied operator ops even at FULL tier.
        assertFalse(AgentPolicy.authorize(obsPeer, "agent_file_write", AiAutonomyTier.FULL, false).allowed)
        assertFalse(AgentPolicy.authorize(obsPeer, "agent_click", AiAutonomyTier.FULL, false).allowed)
        assertFalse(AgentPolicy.authorize(obsPeer, "agent_keep_awake", AiAutonomyTier.FULL, false).allowed)

        // Opt-in gates for UI tree and clipboard.
        assertFalse(AgentPolicy.authorize(ownerPeer, "agent_ui_tree", AiAutonomyTier.OPERATOR, false, uiTreeEnabled = false).allowed)
        assertTrue(AgentPolicy.authorize(ownerPeer, "agent_ui_tree", AiAutonomyTier.OPERATOR, false, uiTreeEnabled = true).allowed)
        assertFalse(AgentPolicy.authorize(ownerPeer, "agent_clipboard_get", AiAutonomyTier.OPERATOR, false, allowClipboard = false).allowed)
        assertTrue(AgentPolicy.authorize(ownerPeer, "agent_clipboard_get", AiAutonomyTier.OPERATOR, false, allowClipboard = true).allowed)

        // Emergency Stop blocks normal ops even at FULL tier.
        assertFalse(AgentPolicy.authorize(ownerPeer, "agent_info", AiAutonomyTier.FULL, true).allowed)
        assertTrue(AgentPolicy.authorize(ownerPeer, "agent_estop", AiAutonomyTier.FULL, true, args = JSONObject().put("stopped", true)).allowed)
    }

    @Test
    fun auditLoggerHashesRedactsAndDetectsTampering() {
        val dir = Files.createTempDirectory("rm_audit_").toFile()
        try {
            val logger = AgentAuditLogger(dir)
            logger.record("peer_a", "agent_type_text", AiAutonomyTier.OPERATOR, true, "ok", JSONObject().put("text", "SECRET_PIN_9999"))
            logger.record("peer_a", "agent_info", AiAutonomyTier.OBSERVE, true, "ok", JSONObject())
            val raw = logger.filePath().readText()
            assertFalse(raw.contains("SECRET_PIN_9999"))
            assertTrue(raw.contains("\"text_bytes\":15"))
            assertTrue(raw.contains("\"args_summary\":[]"))

            val ver = logger.verify()
            assertTrue(ver.getBoolean("verified"))
            assertTrue(ver.getBoolean("chain_checked"))
            assertEquals(2, ver.getInt("entry_count"))

            val lines = logger.filePath().readLines().toMutableList()
            val first = JSONObject(lines[0]).put("reason", "forged")
            lines[0] = first.toString()
            logger.filePath().writeText(lines.joinToString("\n") + "\n")
            assertFalse(logger.verify().getBoolean("verified"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun handlerDispatchesOpsAndEnforcesWorkspaceJail() {
        val dir = Files.createTempDirectory("rm_handler_").toFile()
        try {
            val store = PersistentNodeStore(dir)
            val ctrlId = DeviceIdentity.generate()
            val trust = TrustStore().apply {
                trust(
                    TrustedPeer(
                        peerId = ctrlId.peerId,
                        publicKey = ctrlId.publicKey,
                        label = "desktop",
                        scopes = LanPairingCrypto.DEFAULT_HOST_SCOPES.toSet(),
                    ),
                )
            }
            store.updateAppPrefs {
                it.copy(
                    aiAutonomyTier = AiAutonomyTier.OPERATOR,
                    agentUiTreeEnabled = true,
                    agentAllowClipboard = true,
                )
            }

            var tapped: Pair<Float, Float>? = null
            var lastNav: String? = null
            var lastUrl: String? = null
            var estopState = false
            var lastKeepAwake: Pair<Boolean, Int>? = null
            val fakeJpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xD9.toByte())

            val handler = AndroidAgentControlHandler(
                localPeerId = "peer_android_test",
                baseDir = dir,
                nodeStore = store,
                auditLogger = AgentAuditLogger(dir),
                trustStoreProvider = { trust },
                displaySizeProvider = { 1000 to 2000 },
                screenshotProvider = { _, _ ->
                    JSONObject()
                        .put("ok", true)
                        .put("mime_type", "image/jpeg")
                        .put("image_b64", Base64.getEncoder().encodeToString(fakeJpeg))
                        .put("width", 500)
                        .put("height", 1000)
                },
                uiTreeProvider = { _, _ ->
                    JSONObject().put("ok", true).put("count", 1).put("nodes", JSONArray().put(JSONObject().put("node_id", "n0")))
                },
                uiActionProvider = { id, act, _ -> id == "n0" && act == "click" },
                tapProvider = { x, y, _ ->
                    tapped = x to y
                    true
                },
                navProvider = { act ->
                    lastNav = act
                    true
                },
                clipboardGetProvider = { "clip-val" },
                clipboardSetProvider = { true },
                listAppsProvider = { JSONArray().put(JSONObject().put("id", "com.example.app").put("name", "Example")) },
                launchAppProvider = { it == "com.example.app" },
                openUrlProvider = {
                    lastUrl = it
                    true
                },
                onEmergencyStopChanged = { estopState = it },
                keepAwakeStatusProvider = {
                    JSONObject()
                        .put("active", lastKeepAwake?.first == true)
                        .put("pref_enabled", false)
                        .put("lease_remaining_sec", (lastKeepAwake?.second ?: 0).toLong())
                },
                keepAwakeControlProvider = { enabled, durationSec ->
                    lastKeepAwake = enabled to durationSec
                    JSONObject()
                        .put("ok", true)
                        .put("keep_awake_active", enabled)
                        .put("duration_seconds", durationSec)
                        .put("provenance", "measured")
                },
            )

            // File jail CRUD + traversal rejection.
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_file_write").put("args", JSONObject().put("path", "sub/note.txt").put("content", "hello-android"))), ctrlId.peerId).header.getBoolean("ok"))
            assertEquals("hello-android", handler.handleFrame(Frame(JSONObject().put("op", "agent_file_read").put("args", JSONObject().put("path", "sub/note.txt"))), ctrlId.peerId).header.getString("content"))
            assertEquals(1, handler.handleFrame(Frame(JSONObject().put("op", "agent_file_list").put("args", JSONObject().put("path", "sub"))), ctrlId.peerId).header.getInt("count"))
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_file_delete").put("args", JSONObject().put("path", "sub/note.txt"))), ctrlId.peerId).header.getBoolean("deleted"))

            val escape = handler.handleFrame(Frame(JSONObject().put("op", "agent_file_write").put("args", JSONObject().put("path", "../bad.txt").put("content", "x"))), ctrlId.peerId)
            assertFalse(escape.header.getBoolean("ok"))
            assertTrue(escape.header.has("agent_error"))
            assertFalse(escape.header.has("error"))

            // Click, nav, ui_tree, ui_action, screenshot, clipboard, apps, open_url.
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_click").put("args", JSONObject().put("x", 0.5).put("y", 0.5).put("normalized", true))), ctrlId.peerId).header.getBoolean("ok"))
            assertNotNull(tapped)
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_android_nav").put("args", JSONObject().put("action", "home"))), ctrlId.peerId).header.getBoolean("ok"))
            assertEquals("home", lastNav)
            assertEquals(1, handler.handleFrame(Frame(JSONObject().put("op", "agent_ui_tree")), ctrlId.peerId).header.getInt("count"))
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_ui_action").put("args", JSONObject().put("node_id", "n0").put("action", "click"))), ctrlId.peerId).header.getBoolean("ok"))
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_screenshot")), ctrlId.peerId).header.getBoolean("ok"))
            assertEquals("clip-val", handler.handleFrame(Frame(JSONObject().put("op", "agent_clipboard_get")), ctrlId.peerId).header.getString("text"))
            assertEquals(1, handler.handleFrame(Frame(JSONObject().put("op", "agent_apps_list")), ctrlId.peerId).header.getInt("count"))
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_launch_app").put("args", JSONObject().put("app", "com.example.app"))), ctrlId.peerId).header.getBoolean("ok"))
            assertTrue(handler.handleFrame(Frame(JSONObject().put("op", "agent_open_url").put("args", JSONObject().put("url", "https://example.com"))), ctrlId.peerId).header.getBoolean("ok"))
            assertEquals("https://example.com", lastUrl)
            assertFalse(handler.handleFrame(Frame(JSONObject().put("op", "agent_open_url").put("args", JSONObject().put("url", "file:///etc/passwd"))), ctrlId.peerId).header.getBoolean("ok"))

            // Bounded remote keep-awake control + agent_info reporting.
            val kaEnable = handler.handleFrame(
                Frame(JSONObject().put("op", "agent_keep_awake").put("args", JSONObject().put("enabled", true).put("duration_seconds", 99_999))),
                ctrlId.peerId,
            )
            assertTrue(kaEnable.header.getBoolean("ok"))
            assertTrue(kaEnable.header.getBoolean("keep_awake_active"))
            assertEquals(1_800, kaEnable.header.getInt("duration_seconds"))
            assertEquals(true to 1_800, lastKeepAwake)

            val infoWithKa = handler.handleFrame(Frame(JSONObject().put("op", "agent_info")), ctrlId.peerId)
            assertTrue(infoWithKa.header.getJSONObject("supports").getBoolean("keep_awake"))
            assertTrue(infoWithKa.header.getJSONObject("keep_awake").getBoolean("active"))

            val kaDisable = handler.handleFrame(
                Frame(JSONObject().put("op", "agent_keep_awake").put("args", JSONObject().put("enabled", false))),
                ctrlId.peerId,
            )
            assertTrue(kaDisable.header.getBoolean("ok"))
            assertFalse(kaDisable.header.getBoolean("keep_awake_active"))
            assertEquals(0, kaDisable.header.getInt("duration_seconds"))
            assertEquals(false to 0, lastKeepAwake)

            // E-Stop overrides even at tier OFF and blocks subsequent calls using agent_error.
            store.updateAppPrefs { it.copy(aiAutonomyTier = AiAutonomyTier.OFF) }
            val stopReply = handler.handleFrame(Frame(JSONObject().put("op", "agent_estop").put("args", JSONObject().put("stopped", true))), ctrlId.peerId)
            assertTrue(stopReply.header.getBoolean("emergency_stopped"))
            assertTrue(estopState)

            val blocked = handler.handleFrame(Frame(JSONObject().put("op", "agent_info")), ctrlId.peerId)
            assertFalse(blocked.header.getBoolean("ok"))
            assertTrue(blocked.header.getString("agent_error").contains("Emergency stop"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun workerServerRoutesEncryptedAgentFrameWithRemotePeerId() {
        val dir = Files.createTempDirectory("rm_ws_agent_").toFile()
        try {
            val store = PersistentNodeStore(dir)
            val serverId = DeviceIdentity.generate()
            val clientId = DeviceIdentity.generate()
            val serverTrust = TrustStore().apply {
                trust(TrustedPeer(clientId.peerId, clientId.publicKey, "ctrl", LanPairingCrypto.DEFAULT_HOST_SCOPES.toSet()))
            }
            val clientTrust = TrustStore().apply {
                trust(TrustedPeer(serverId.peerId, serverId.publicKey, "phone", LanPairingCrypto.DEFAULT_HOST_SCOPES.toSet()))
            }
            store.updateAppPrefs { it.copy(aiAutonomyTier = AiAutonomyTier.OBSERVE) }
            val handler = AndroidAgentControlHandler(
                localPeerId = serverId.peerId,
                baseDir = dir,
                nodeStore = store,
                auditLogger = AgentAuditLogger(dir),
                trustStoreProvider = { serverTrust },
            )
            val server = AndroidWorkerServer(
                identity = serverId,
                trustStore = serverTrust,
                inventoryProvider = { JSONObject() },
                agentFrameHandler = { frame, peerId -> handler.handleFrame(frame, peerId) },
            )
            val port = server.start("127.0.0.1", 0)
            try {
                Socket("127.0.0.1", port).use { sock ->
                    val codec = FrameCodec()
                    val inp = sock.getInputStream()
                    val out = sock.getOutputStream()
                    val hs = SessionHandshake(clientId, clientTrust, isServer = false)
                    out.write(codec.encode(Frame(hs.createHello().put("op", "handshake_hello"))))
                    out.flush()
                    val buf = ByteArrayOutputStream()
                    val chunk = ByteArray(8192)
                    var session: org.valgorithms.rigmesh.security.SecureSession? = null
                    while (session == null) {
                        val n = inp.read(chunk)
                        assertTrue(n > 0)
                        buf.write(chunk, 0, n)
                        for (f in codec.drain(buf)) {
                            session = hs.complete(f.header)
                        }
                    }
                    val enc = session.encrypt(codec.encode(Frame(JSONObject().put("op", "agent_info"))))
                    out.write(codec.encode(Frame(JSONObject().put("op", "aead"), enc)))
                    out.flush()
                    var reply: Frame? = null
                    while (reply == null) {
                        val n = inp.read(chunk)
                        assertTrue(n > 0)
                        buf.write(chunk, 0, n)
                        for (f in codec.drain(buf)) {
                            val plain = session.decrypt(f.payload)
                            reply = codec.decodeSingle(plain)
                        }
                    }
                    assertTrue(reply.header.getBoolean("ok"))
                    assertEquals("android", reply.header.getString("os_env"))
                    assertEquals("observe", reply.header.getString("ai_autonomy_tier"))
                }
            } finally {
                server.stop()
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
