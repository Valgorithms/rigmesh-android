package org.valgorithms.rigmesh.service

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.peripherals.AndroidTouchGestureTranslator
import org.valgorithms.rigmesh.peripherals.HidEvent
import org.valgorithms.rigmesh.peripherals.InputEventKind
import org.valgorithms.rigmesh.peripherals.InputPacketCodec
import org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.stream.EncodedMediaFrame
import org.valgorithms.rigmesh.stream.MediaPacketCodec
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Pure JVM host session controller handling encrypted UDP RPCs and RMHI input datagrams
 * for Android screen sharing and opt-in remote touch control.
 */
class AndroidHostSessionController(
    private val localPeerId: String,
    private val trustStoreProvider: () -> TrustStore,
    private val videoWidthProvider: () -> Int,
    private val videoHeightProvider: () -> Int,
    private val videoFpsProvider: () -> Int = { 30 },
    private val videoBitrateKbpsProvider: () -> Int = { 2500 },
    private val isInputLiveProvider: () -> Boolean,
    private val gestureTranslator: AndroidTouchGestureTranslator,
    private val onAction: (TranslatedAndroidAction) -> Unit,
    private val onRequestKeyFrame: () -> Unit,
    private val clockMsProvider: () -> Long = { System.currentTimeMillis() },
    private val provenance: String = "measured",
    private val agentFrameHandler: ((Frame, String) -> Frame)? = null,
) {
    private data class StreamSession(
        val sessionId: String,
        val peerId: String,
        @Volatile var lastSeenMs: Long,
        val skipCrc: Boolean = false,
        val maxFragmentPayload: Int = MediaPacketCodec.DEFAULT_MAX_FRAGMENT_PAYLOAD,
    )
    private data class InputLease(val leaseId: String, val peerId: String, val grantedScopes: Set<String>, @Volatile var lastSeenMs: Long)

    private val streamSessions = ConcurrentHashMap<String, StreamSession>()
    private val inputLeases = ConcurrentHashMap<String, InputLease>()

    fun handleFrame(frame: Frame, remotePeerId: String): Frame {
        pruneExpired()
        val op = frame.header.optString("op", "")
        if (op == "ping") {
            return Frame(JSONObject().put("ok", true).put("pong", true).put("os_env", "android"))
        }

        val peer = trustStoreProvider().get(remotePeerId)
        if (peer == null || peer.revoked) {
            revokePeer(remotePeerId)
            return Frame(JSONObject().put("ok", false).put("error", "untrusted or revoked peer"))
        }
        if (op.startsWith("agent_")) {
            return agentFrameHandler?.invoke(frame, remotePeerId)
                ?: Frame(JSONObject().put("ok", false).put("agent_error", "Agent control handler is not configured."))
        }

        return when (op) {
            "stream_open" -> handleStreamOpen(frame.header, remotePeerId, peer.scopes)
            "stream_feedback" -> handleStreamFeedback(frame.header, remotePeerId)
            "stream_request_idr" -> handleStreamRequestIdr(frame.header, remotePeerId)
            "stream_close" -> handleStreamClose(frame.header, remotePeerId)
            "stream_status" -> handleStreamStatus()
            "peripheral_lease_acquire" -> handleLeaseAcquire(frame.header, remotePeerId, peer.scopes)
            "peripheral_lease_release" -> handleLeaseRelease(remotePeerId)
            "peripheral_status" -> handlePeripheralStatus()
            "peripheral_release_all" -> handleReleaseAll(remotePeerId)
            "peripheral_event" -> handlePeripheralEventRpc(frame.header, remotePeerId)
            else -> Frame(JSONObject().put("ok", false).put("error", "unsupported op: $op"))
        }
    }

    fun handleDatagram(payload: ByteArray, remotePeerId: String): Boolean {
        pruneExpired()
        val peer = trustStoreProvider().get(remotePeerId)
        if (peer == null || peer.revoked) {
            revokePeer(remotePeerId)
            return false
        }
        val event = try {
            InputPacketCodec.decode(payload)
        } catch (_: Exception) {
            return false
        }
        return handleHidEvent(event, remotePeerId)
    }

    fun activeStreamPeerIds(): Set<String> {
        pruneExpired()
        val trust = trustStoreProvider()
        val out = linkedSetOf<String>()
        for (sess in streamSessions.values) {
            val peer = trust.get(sess.peerId)
            if (peer != null && !peer.revoked) {
                out.add(sess.peerId)
            }
        }
        return out
    }

    fun broadcastVideoFrame(
        frame: EncodedMediaFrame,
        sendDatagram: (String, ByteArray) -> Boolean,
    ): Int = broadcastVideoFrameBatch(frame) { peerId, frags ->
        var c = 0
        for (frag in frags) {
            if (sendDatagram(peerId, frag)) c++
        }
        c
    }

    fun broadcastVideoFrameBatch(
        frame: EncodedMediaFrame,
        sendDatagrams: (String, List<ByteArray>) -> Int,
    ): Int {
        pruneExpired()
        val trust = trustStoreProvider()
        val peerIds = linkedSetOf<String>()
        var allSkipCrc = true
        var minMtu = 1400
        for (sess in streamSessions.values) {
            val peer = trust.get(sess.peerId)
            if (peer != null && !peer.revoked) {
                peerIds.add(sess.peerId)
                if (!sess.skipCrc) allSkipCrc = false
                if (sess.maxFragmentPayload < minMtu) minMtu = sess.maxFragmentPayload
            }
        }
        if (peerIds.isEmpty()) {
            return 0
        }
        val effectiveMtu = minMtu.coerceIn(512, 1400)
        val frags = MediaPacketCodec.fragment(frame, effectiveMtu, skipCrc = allSkipCrc)
        var sentCount = 0
        for (peerId in peerIds) {
            sentCount += sendDatagrams(peerId, frags)
        }
        return sentCount
    }

    fun clearAll() {
        streamSessions.clear()
        inputLeases.clear()
        gestureTranslator.translate(HidEvent(0L, 0L, InputEventKind.RELEASE_ALL))
    }

    private fun handleStreamOpen(header: JSONObject, remotePeerId: String, peerScopes: Set<String>): Frame {
        if (!peerScopes.contains("stream_view")) {
            return Frame(JSONObject().put("ok", false).put("error", "peer lacks stream_view scope"))
        }
        val sid = "asess_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val nowMs = clockMsProvider()
        val nowSec = nowMs / 1000L
        val skipCrc = header.optBoolean("rmms_skip_crc", false)
        val maxFrag = header.optInt("max_fragment_payload", MediaPacketCodec.DEFAULT_MAX_FRAGMENT_PAYLOAD).coerceIn(512, 1400)
        streamSessions[sid] = StreamSession(sid, remotePeerId, nowMs, skipCrc = skipCrc, maxFragmentPayload = maxFrag)
        onRequestKeyFrame()

        val width = videoWidthProvider().coerceAtLeast(160)
        val height = videoHeightProvider().coerceAtLeast(160)
        val fps = videoFpsProvider().coerceIn(5, 60)
        val bitrate = videoBitrateKbpsProvider().coerceIn(500, 12_000)
        val appId = header.optString("application_id", "android-screen")

        val profileJson = JSONObject()
            .put("width", width)
            .put("height", height)
            .put("fps", fps)
            .put("bitrate_kbps", bitrate)
            .put("video_codec", "h264")
            .put("audio_codec", "opus")
            .put("audio_bitrate_kbps", 128)
            .put("audio_channels", 2)
            .put("audio_sample_rate_hz", 48_000)
            .put("keyframe_interval_frames", fps)
            .put("max_packet_bytes", 1200)

        val sessionJson = JSONObject()
            .put("session_id", sid)
            .put("peer_id", remotePeerId)
            .put("application_id", appId)
            .put("network_scope", "wan_direct")
            .put("profile", profileJson)
            .put("max_allowed_bitrate_kbps", 12_000)
            .put("active", true)
            .put("idr_pending", true)
            .put("frames_sent", 0)
            .put("audio_packets_sent", 0)
            .put("idr_requests", 0)
            .put("dropped_frames", 0)
            .put("started_at_unix", nowSec)
            .put("provenance", provenance)
            .put("os_env", "android")

        return Frame(JSONObject().put("ok", true).put("session", sessionJson))
    }

    private fun handleStreamFeedback(header: JSONObject, remotePeerId: String): Frame {
        val fb = header.optJSONObject("feedback")
        val sid = fb?.optString("session_id", "").orEmpty()
        val sess = streamSessions[sid]
        if (sess != null && sess.peerId == remotePeerId) {
            sess.lastSeenMs = clockMsProvider()
            if (fb?.optBoolean("request_idr", false) == true) {
                onRequestKeyFrame()
            }
        }
        return Frame(JSONObject().put("ok", true))
    }

    private fun handleStreamRequestIdr(header: JSONObject, remotePeerId: String): Frame {
        val sid = header.optString("session_id", "")
        val sess = streamSessions[sid]
        if (sess != null && sess.peerId == remotePeerId) {
            sess.lastSeenMs = clockMsProvider()
            onRequestKeyFrame()
        }
        return Frame(JSONObject().put("ok", true))
    }

    private fun handleStreamClose(header: JSONObject, remotePeerId: String): Frame {
        val sid = header.optString("session_id", "")
        val sess = streamSessions[sid]
        if (sess != null && sess.peerId == remotePeerId) {
            streamSessions.remove(sid)
        }
        return Frame(JSONObject().put("ok", true))
    }

    private fun handleStreamStatus(): Frame {
        return Frame(
            JSONObject()
                .put("ok", true)
                .put("encoder", "android-mediacodec-h264")
                .put("os_env", "android")
                .put("active_sessions", streamSessions.size)
                .put("provenance", provenance)
        )
    }

    private fun handleLeaseAcquire(header: JSONObject, remotePeerId: String, peerScopes: Set<String>): Frame {
        val reqScopesArr = header.optJSONArray("scopes")
        val requested = if (reqScopesArr != null && reqScopesArr.length() > 0) {
            (0 until reqScopesArr.length()).mapNotNull { idx ->
                reqScopesArr.optString(idx, "").trim().takeIf { it.isNotEmpty() }
            }.toSet()
        } else {
            setOf("input_pointer")
        }
        val granted = requested.intersect(peerScopes).intersect(ALLOWED_INPUT_SCOPES)
        if (granted.isEmpty()) {
            return Frame(JSONObject().put("ok", false).put("error", "no input scopes granted to peer"))
        }
        val nowMs = clockMsProvider()
        val nowSec = nowMs / 1000L
        val leaseId = "alease_" + UUID.randomUUID().toString().replace("-", "").take(12)
        inputLeases[remotePeerId] = InputLease(leaseId, remotePeerId, granted, nowMs)

        val leaseJson = JSONObject()
            .put("lease_id", leaseId)
            .put("peer_id", remotePeerId)
            .put("target_peer_id", localPeerId)
            .put("granted_scopes", JSONArray(granted.sorted()))
            .put("network_scope", "wan_direct")
            .put("gamepad_slot", JSONObject.NULL)
            .put("issued_at_unix", nowSec)
            .put("expires_at_unix", nowSec + 3600L)
            .put("idle_timeout_seconds", 300)
            .put("active", true)
            .put("revoked", false)

        return Frame(JSONObject().put("ok", true).put("lease", leaseJson))
    }

    private fun handleLeaseRelease(remotePeerId: String): Frame {
        inputLeases.remove(remotePeerId)
        val act = gestureTranslator.translate(HidEvent(0L, 0L, InputEventKind.RELEASE_ALL))
        if (act != null) {
            onAction(act)
        }
        return Frame(JSONObject().put("ok", true))
    }

    private fun handlePeripheralStatus(): Frame {
        val live = isInputLiveProvider()
        return Frame(
            JSONObject()
                .put("ok", true)
                .put("driver", if (live) "android-accessibility" else "android-observe-only")
                .put("os_env", "android")
                .put("live_input", live)
                .put("active_leases", inputLeases.size)
        )
    }

    private fun handleReleaseAll(remotePeerId: String): Frame {
        inputLeases[remotePeerId]?.let { it.lastSeenMs = clockMsProvider() }
        val act = gestureTranslator.translate(HidEvent(0L, 0L, InputEventKind.RELEASE_ALL))
        if (act != null) {
            onAction(act)
        }
        return Frame(JSONObject().put("ok", true))
    }

    private fun handlePeripheralEventRpc(header: JSONObject, remotePeerId: String): Frame {
        val evObj = header.optJSONObject("event")
            ?: return Frame(JSONObject().put("ok", false).put("error", "missing event payload"))
        val kindWire = evObj.optString("kind", "release_all")
        val kind = InputEventKind.entries.firstOrNull { it.wireValue == kindWire }
            ?: return Frame(JSONObject().put("ok", false).put("error", "unknown event kind: $kindWire"))
        val event = HidEvent(
            seq = evObj.optLong("seq", 0L),
            timestampUs = evObj.optLong("timestamp_us", 0L),
            kind = kind,
            code = evObj.optInt("code", 0),
            dx = evObj.optInt("dx", 0),
            dy = evObj.optInt("dy", 0),
            wheelX = evObj.optInt("wheel_x", 0),
            wheelY = evObj.optInt("wheel_y", 0),
            pressed = evObj.optBoolean("pressed", false),
        )
        val ok = handleHidEvent(event, remotePeerId)
        return Frame(JSONObject().put("ok", ok))
    }

    private fun handleHidEvent(event: HidEvent, remotePeerId: String): Boolean {
        val lease = inputLeases[remotePeerId] ?: return false
        lease.lastSeenMs = clockMsProvider()
        val allowed = when (event.kind) {
            InputEventKind.RELEASE_ALL -> true
            InputEventKind.POINTER_MOVE_REL,
            InputEventKind.POINTER_MOVE_ABS,
            InputEventKind.POINTER_BUTTON,
            InputEventKind.POINTER_WHEEL -> lease.grantedScopes.contains("input_pointer")
            InputEventKind.KEY_DOWN,
            InputEventKind.KEY_UP -> {
                val isNavKey = event.code == 0x29 || event.code == 0x4A || event.code == 0x65
                lease.grantedScopes.contains("input_keyboard") ||
                    (isNavKey && lease.grantedScopes.contains("input_pointer"))
            }
            InputEventKind.GAMEPAD_STATE -> lease.grantedScopes.contains("input_gamepad")
            InputEventKind.CLIPBOARD_SYNC -> false
        }
        if (!allowed) {
            return false
        }
        val action = gestureTranslator.translate(event) ?: return true
        onAction(action)
        return true
    }

    private fun revokePeer(peerId: String) {
        for ((sid, sess) in streamSessions.entries) {
            if (sess.peerId == peerId) {
                streamSessions.remove(sid)
            }
        }
        if (inputLeases.remove(peerId) != null) {
            val act = gestureTranslator.translate(HidEvent(0L, 0L, InputEventKind.RELEASE_ALL))
            if (act != null) {
                onAction(act)
            }
        }
    }

    private fun pruneExpired() {
        val now = clockMsProvider()
        for ((sid, sess) in streamSessions.entries) {
            if (now - sess.lastSeenMs > STREAM_IDLE_TIMEOUT_MS) {
                streamSessions.remove(sid)
            }
        }
        for ((peerId, lease) in inputLeases.entries) {
            if (now - lease.lastSeenMs > INPUT_IDLE_TIMEOUT_MS) {
                inputLeases.remove(peerId)
            }
        }
    }

    companion object {
        const val STREAM_IDLE_TIMEOUT_MS = 30_000L
        const val INPUT_IDLE_TIMEOUT_MS = 300_000L
        val ALLOWED_INPUT_SCOPES = setOf("input_pointer", "input_keyboard", "input_gamepad")
    }
}
