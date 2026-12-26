package org.valgorithms.rigmesh.bsm

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient
import java.security.SecureRandom
import kotlin.math.roundToLong

enum class BsmAction(val wireValue: String) {
    START("start"),
    STOP("stop"),
    RESTART("restart"),
    WAKE("wake");

    companion object {
        fun fromWire(raw: String): BsmAction {
            val normalized = raw.trim().lowercase()
            return entries.firstOrNull { it.wireValue == normalized }
                ?: throw IllegalArgumentException(
                    "Disallowed BSM action '$normalized'. Allowed: start, stop, restart, wake."
                )
        }
    }
}

data class BsmRegionState(
    val regionId: String,
    val displayName: String,
    val state: String,
    val players: Int?,
    val provenance: String,
)

data class BsmHostHeadroom(
    val logicalCores: Int?,
    val freeCores: Double?,
    val freeMemoryMb: Long?,
    val totalMemoryMb: Long?,
    val freeDiskMb: Long?,
    val provenance: String,
    val ok: Boolean = true,
    val error: String? = null,
) {
    fun formatSummary(): String {
        if (!ok) {
            return "Headroom unavailable: ${error ?: "error"} [$provenance]"
        }
        val coresText = when {
            freeCores != null && logicalCores != null -> "${formatCores(freeCores)}/$logicalCores free"
            logicalCores != null -> "?/$logicalCores free"
            freeCores != null -> "${formatCores(freeCores)} free"
            else -> "unknown"
        }
        val memText = when {
            freeMemoryMb != null && totalMemoryMb != null -> "$freeMemoryMb/$totalMemoryMb MB free"
            freeMemoryMb != null -> "$freeMemoryMb MB free"
            totalMemoryMb != null -> "$totalMemoryMb MB total"
            else -> "unknown"
        }
        val diskText = if (freeDiskMb != null) "$freeDiskMb MB free" else "unknown"
        return "Cores: $coresText | RAM: $memText | Disk: $diskText [$provenance]"
    }

    private fun formatCores(value: Double): String {
        return if (value % 1.0 == 0.0) {
            value.toInt().toString()
        } else {
            "%.1f".format(java.util.Locale.US, value)
        }
    }
}

data class BsmPanelSnapshot(
    val ok: Boolean,
    val regions: List<BsmRegionState>,
    val hostMetrics: BsmHostHeadroom,
    val wanReady: Boolean,
    val tunnelsActive: Int,
    val provenance: String,
    val error: String? = null,
)

data class BsmActionResult(
    val ok: Boolean,
    val op: String,
    val regionId: String?,
    val action: String?,
    val status: String,
    val message: String,
    val provenance: String,
    val error: String? = null,
)

data class BsmHelloResult(
    val ok: Boolean,
    val protocol: String,
    val serverVersion: String,
    val capabilities: List<String>,
    val provenance: String,
    val error: String? = null,
)

/**
 * Operator client for BYOND / Civ13 Server Ops (BSM) over existing encrypted
 * LAN/WAN Rigmesh RM01 sessions.
 *
 * Uses Rigmesh's mutual Ed25519 + X25519 AEAD sessions only — zero TLS and
 * zero custom CA certificates required, so it works directly over mobile data.
 */
class BsmOperatorClient(
    private val transport: (Frame) -> Frame,
) {
    fun hello(): BsmHelloResult {
        val clean = sendAndSanitize(OP_HELLO)
        val ok = clean.optBoolean("ok", !clean.has("error"))
        val error = sanitizeOptionalText(clean, "error")
        val protocol = sanitizeFieldString(clean, "protocol", "rm01")
        val version = when {
            !clean.isNull("version") -> sanitizeFieldString(clean, "version", "unknown")
            !clean.isNull("server_version") -> sanitizeFieldString(clean, "server_version", "unknown")
            else -> "unknown"
        }
        val caps = mutableListOf<String>()
        val capsArr = clean.optJSONArray("capabilities")
        if (capsArr != null) {
            for (i in 0 until capsArr.length()) {
                val cap = capsArr.optString(i, "").trim()
                if (cap.isNotEmpty()) {
                    caps.add(sanitizeText(cap))
                }
            }
        }
        val provenance = normalizeProvenance(clean.opt("provenance"))
        return BsmHelloResult(
            ok = ok,
            protocol = protocol,
            serverVersion = version,
            capabilities = caps,
            provenance = provenance,
            error = error,
        )
    }

    fun panelSnapshot(peerId: String? = null): BsmPanelSnapshot {
        val header = JSONObject()
        putOptionalPeerId(header, peerId)
        val clean = sendAndSanitize(OP_PANEL_SNAPSHOT, header)
        val ok = clean.optBoolean("ok", !clean.has("error"))
        val root = clean.optJSONObject("snapshot") ?: clean.optJSONObject("panel") ?: clean
        val error = sanitizeOptionalText(clean, "error") ?: sanitizeOptionalText(root, "error")
        val provenance = normalizeProvenance(
            if (!root.isNull("provenance")) root.opt("provenance") else clean.opt("provenance")
        )
        val hostMetricsObj = root.optJSONObject("host_metrics")
            ?: root.optJSONObject("metrics")
            ?: JSONObject()
        val hostMetrics = parseHostHeadroom(
            obj = hostMetricsObj,
            fallbackProvenance = provenance,
            ok = ok,
            error = error,
        )
        val wanReady = root.optBoolean("wan_ready", false)
        val tunnelsActive = optNullableNonNegativeInt(root, "tunnels_active") ?: 0
        val regions = parseRegions(root.optJSONArray("regions"), provenance)
        return BsmPanelSnapshot(
            ok = ok,
            regions = regions,
            hostMetrics = hostMetrics,
            wanReady = wanReady,
            tunnelsActive = tunnelsActive,
            provenance = provenance,
            error = error,
        )
    }

    fun metrics(peerId: String? = null): BsmHostHeadroom {
        val header = JSONObject()
        putOptionalPeerId(header, peerId)
        val clean = sendAndSanitize(OP_METRICS, header)
        val ok = clean.optBoolean("ok", !clean.has("error"))
        val error = sanitizeOptionalText(clean, "error")
        val root = clean.optJSONObject("metrics") ?: clean.optJSONObject("host_metrics") ?: clean
        val fallbackProvenance = normalizeProvenance(
            if (!root.isNull("provenance")) root.opt("provenance") else clean.opt("provenance")
        )
        return parseHostHeadroom(
            obj = root,
            fallbackProvenance = fallbackProvenance,
            ok = ok,
            error = error,
        )
    }

    fun regionAction(
        regionId: String,
        action: BsmAction,
        peerId: String? = null,
        confirmed: Boolean = false,
        receiptId: String? = null,
    ): BsmActionResult {
        val validRegionId = validateRegionId(regionId)
        val header = JSONObject()
            .put("region_id", validRegionId)
            .put("action", action.wireValue)
        if (action == BsmAction.STOP || action == BsmAction.RESTART) {
            require(confirmed) {
                "BSM action '${action.wireValue}' requires confirmed = true."
            }
            val effectiveReceiptId = if (receiptId == null) {
                generateReceiptId(action.wireValue)
            } else {
                validateReceiptId(receiptId)
            }
            header.put("confirmed", true)
            header.put("receipt_id", effectiveReceiptId)
        } else if (confirmed) {
            val effectiveReceiptId = if (receiptId == null) {
                generateReceiptId(action.wireValue)
            } else {
                validateReceiptId(receiptId)
            }
            header.put("confirmed", true)
            header.put("receipt_id", effectiveReceiptId)
        }
        putOptionalPeerId(header, peerId)
        val clean = sendAndSanitize(OP_PANEL_ACTION, header)
        val ok = clean.optBoolean("ok", !clean.has("error"))
        val error = sanitizeOptionalText(clean, "error")
        val provenance = normalizeProvenance(clean.opt("provenance"))
        val status = sanitizeFieldString(clean, "status", if (ok) "ok" else "error")
        val fallbackMessage = error
            ?: if (ok) "${action.wireValue} requested for $validRegionId" else "Action rejected"
        val message = sanitizeFieldString(clean, "message", fallbackMessage)
        val replyRegion = sanitizeOptionalText(clean, "region_id")
            ?.let { normalizeRegionId(it) }
            ?.takeIf { isValidRegionId(it) }
            ?: validRegionId
        val replyAction = sanitizeOptionalText(clean, "action") ?: action.wireValue
        return BsmActionResult(
            ok = ok,
            op = OP_PANEL_ACTION,
            regionId = replyRegion,
            action = replyAction,
            status = status,
            message = message,
            provenance = provenance,
            error = error,
        )
    }

    fun estop(
        confirmed: Boolean = false,
        receiptId: String? = null,
        reason: String? = null,
    ): BsmActionResult {
        require(confirmed) {
            "bsm.estop requires confirmed = true."
        }
        val effectiveReceiptId = if (receiptId == null) {
            generateReceiptId("estop")
        } else {
            validateReceiptId(receiptId)
        }
        val header = JSONObject()
            .put("confirmed", true)
            .put("receipt_id", effectiveReceiptId)
        if (reason != null) {
            val trimmedReason = sanitizeText(reason.trim()).take(MAX_ESTOP_REASON_CHARS)
            if (trimmedReason.isNotEmpty()) {
                header.put("reason", trimmedReason)
            }
        }
        val clean = sendAndSanitize(OP_ESTOP, header)
        val ok = clean.optBoolean("ok", !clean.has("error"))
        val error = sanitizeOptionalText(clean, "error")
        val provenance = normalizeProvenance(clean.opt("provenance"))
        val status = sanitizeFieldString(clean, "status", if (ok) "stopped" else "error")
        val fallbackMessage = error
            ?: if (ok) "Emergency stop executed." else "Emergency stop failed."
        val message = sanitizeFieldString(clean, "message", fallbackMessage)
        return BsmActionResult(
            ok = ok,
            op = OP_ESTOP,
            regionId = null,
            action = "estop",
            status = status,
            message = message,
            provenance = provenance,
            error = error,
        )
    }

    private fun sendAndSanitize(op: String, extraHeader: JSONObject = JSONObject()): JSONObject {
        val reqHeader = JSONObject(extraHeader.toString()).put("op", op)
        val reply = transport(Frame(reqHeader))
        return sanitizeResponseHeader(reply.header)
    }

    private fun parseRegions(arr: JSONArray?, defaultProvenance: String): List<BsmRegionState> {
        if (arr == null) return emptyList()
        val out = mutableListOf<BsmRegionState>()
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val rawId = when {
                !item.isNull("region_id") -> item.optString("region_id", "")
                !item.isNull("id") -> item.optString("id", "")
                else -> ""
            }.trim()
            if (!isReadableRegionId(rawId)) continue
            val displayName = when {
                !item.isNull("display_name") -> sanitizeFieldString(item, "display_name", rawId)
                !item.isNull("name") -> sanitizeFieldString(item, "name", rawId)
                else -> rawId
            }
            val state = when {
                !item.isNull("state") -> sanitizeFieldString(item, "state", "unknown")
                !item.isNull("status") -> sanitizeFieldString(item, "status", "unknown")
                !item.isNull("run") -> sanitizeFieldString(item, "run", "unknown")
                else -> "unknown"
            }
            val players = optNullableNonNegativeInt(item, "players")
                ?: optNullableNonNegativeInt(item, "player_count")
            val provenance = if (!item.isNull("provenance")) {
                normalizeProvenance(item.opt("provenance"))
            } else {
                defaultProvenance
            }
            out.add(
                BsmRegionState(
                    regionId = rawId,
                    displayName = displayName,
                    state = state,
                    players = players,
                    provenance = provenance,
                )
            )
        }
        return out
    }

    private fun parseHostHeadroom(
        obj: JSONObject,
        fallbackProvenance: String,
        ok: Boolean,
        error: String?,
    ): BsmHostHeadroom {
        val provenance = if (!obj.isNull("provenance")) {
            normalizeProvenance(obj.opt("provenance"))
        } else {
            fallbackProvenance
        }
        return BsmHostHeadroom(
            logicalCores = optNullableNonNegativeInt(obj, "logical_cores"),
            freeCores = optNullableNonNegativeDouble(obj, "free_cores"),
            freeMemoryMb = optNullableNonNegativeLong(obj, "free_memory_mb"),
            totalMemoryMb = optNullableNonNegativeLong(obj, "total_memory_mb"),
            freeDiskMb = optNullableNonNegativeLong(obj, "free_disk_mb"),
            provenance = provenance,
            ok = ok,
            error = error,
        )
    }

    private fun putOptionalPeerId(header: JSONObject, peerId: String?) {
        if (peerId == null) return
        require(PEER_ID_REGEX.matches(peerId)) {
            "Invalid peer_id format."
        }
        header.put("peer_id", peerId)
    }

    companion object {
        const val OP_HELLO = "bsm.hello"
        const val OP_PANEL_SNAPSHOT = "bsm.panel.snapshot"
        const val OP_METRICS = "bsm.metrics"
        const val OP_PANEL_ACTION = "bsm.panel.action"
        const val OP_ESTOP = "bsm.estop"

        private val SUBMIT_REGION_ID_REGEX = Regex("^[a-z0-9][a-z0-9_-]{0,31}$")
        private val READ_REGION_ID_REGEX = Regex("^[A-Za-z0-9._-]{1,64}$")
        private val RECEIPT_ID_REGEX = Regex("^[A-Za-z0-9._-]{8,64}$")
        private val PEER_ID_REGEX = Regex("^[A-Za-z0-9._:-]{1,128}$")
        private val ALLOWED_PROVENANCE = setOf("measured", "simulated", "untested", "wsl2")
        private val SENSITIVE_PATH_KEYS = listOf("path", "_dir", "directory", "cwd", "logfile", "log_file")
        private val SECRET_KV_REGEX = Regex("(?i)\\b(bearer\\s+[A-Za-z0-9._~+/=-]+|(?:token|secret|password|passwd|api_?key)\\s*[:=]\\s*[^\\s,;\"']+)")
        private val WIN_ABS_PATH_REGEX = Regex("(?i)\\b[A-Z]:[\\\\/][^\\s\"']*")
        private val POSIX_ABS_PATH_REGEX = Regex("(?<![A-Za-z0-9:/])/(?:etc|var|opt|root|tmp|home|Users|mnt|data|storage|srv|usr|proc|sys)(?:/[^\\s\"']*)?")
        private const val MAX_ESTOP_REASON_CHARS = 200
        private val receiptRng = SecureRandom()

        fun fromUdp(udpClient: AndroidUdpTransportClient): BsmOperatorClient =
            BsmOperatorClient { frame ->
                val op = frame.header.optString("op")
                val extra = JSONObject(frame.header.toString()).apply { remove("op") }
                udpClient.sendFrame(op, extra, frame.payload)
            }

        fun fromTcp(
            tcpClient: AndroidPoolClient,
            host: String,
            port: Int,
            timeoutMs: Int = 5000,
        ): BsmOperatorClient =
            BsmOperatorClient { frame ->
                val op = frame.header.optString("op")
                val extra = JSONObject(frame.header.toString()).apply { remove("op") }
                tcpClient.request(host, port, op, extra, frame.payload, timeoutMs)
            }

        fun normalizeRegionId(regionId: String): String = regionId.trim().lowercase()

        fun isReadableRegionId(regionId: String): Boolean =
            READ_REGION_ID_REGEX.matches(regionId) && !regionId.contains("..")

        fun isValidRegionId(regionId: String): Boolean =
            SUBMIT_REGION_ID_REGEX.matches(normalizeRegionId(regionId))

        fun validateRegionId(regionId: String): String {
            val normalized = normalizeRegionId(regionId)
            require(SUBMIT_REGION_ID_REGEX.matches(normalized)) {
                "Invalid region_id: must match ^[a-z0-9][a-z0-9_-]{0,31}$."
            }
            return normalized
        }

        fun isValidReceiptId(receiptId: String): Boolean =
            RECEIPT_ID_REGEX.matches(receiptId)

        fun validateReceiptId(receiptId: String): String {
            val trimmed = receiptId.trim()
            require(RECEIPT_ID_REGEX.matches(trimmed)) {
                "Invalid receipt_id: must match ^[A-Za-z0-9._-]{8,64}$."
            }
            return trimmed
        }

        fun generateReceiptId(prefix: String = "rcpt"): String {
            val safePrefix = prefix.lowercase().replace(Regex("[^a-z0-9_-]"), "").take(16).ifEmpty { "rcpt" }
            val bytes = ByteArray(8)
            receiptRng.nextBytes(bytes)
            val hex = bytes.joinToString("") { "%02x".format(it) }
            return "$safePrefix-$hex"
        }

        fun normalizeProvenance(raw: Any?): String {
            val text = (raw as? String)?.trim()?.lowercase().orEmpty()
            return if (text in ALLOWED_PROVENANCE) text else "untested"
        }

        fun sanitizeText(input: String): String {
            var text = PrivacySanitizer.sanitizeString(input)
            text = SECRET_KV_REGEX.replace(text, PrivacySanitizer.REDACTED)
            text = WIN_ABS_PATH_REGEX.replace(text, "[REDACTED_PATH]")
            text = POSIX_ABS_PATH_REGEX.replace(text, "[REDACTED_PATH]")
            return text
        }

        fun sanitizeResponseHeader(header: JSONObject): JSONObject {
            val privacyClean = PrivacySanitizer.sanitizeJson(header)
            return scrubPathsAndSecrets(privacyClean)
        }

        private fun scrubPathsAndSecrets(obj: JSONObject): JSONObject {
            val out = JSONObject()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                val lower = key.trim().lowercase()
                if (SENSITIVE_PATH_KEYS.any { lower.contains(it) }) {
                    out.put(key, PrivacySanitizer.REDACTED)
                } else {
                    out.put(key, scrubValue(obj.opt(key)))
                }
            }
            return out
        }

        private fun scrubValue(value: Any?): Any? {
            return when (value) {
                is JSONObject -> scrubPathsAndSecrets(value)
                is JSONArray -> {
                    val arr = JSONArray()
                    for (i in 0 until value.length()) {
                        arr.put(scrubValue(value.opt(i)))
                    }
                    arr
                }
                is String -> sanitizeText(value)
                else -> value
            }
        }

        private fun sanitizeFieldString(obj: JSONObject, key: String, fallback: String): String {
            if (!obj.has(key) || obj.isNull(key)) return fallback
            val value = obj.optString(key, "").trim()
            return if (value.isEmpty()) fallback else sanitizeText(value)
        }

        private fun sanitizeOptionalText(obj: JSONObject, key: String): String? {
            if (!obj.has(key) || obj.isNull(key)) return null
            val value = obj.optString(key, "").trim()
            return if (value.isEmpty()) null else sanitizeText(value)
        }

        private fun optNullableNonNegativeInt(obj: JSONObject, key: String): Int? {
            if (!obj.has(key) || obj.isNull(key)) return null
            val raw = obj.opt(key) ?: return null
            val parsed = when (raw) {
                is Int -> raw
                is Short -> raw.toInt()
                is Byte -> raw.toInt()
                is Long -> if (raw in 0L..Int.MAX_VALUE.toLong()) raw.toInt() else return null
                is Double -> if (raw.isFinite() && raw % 1.0 == 0.0 && raw in 0.0..Int.MAX_VALUE.toDouble()) raw.toInt() else return null
                is String -> raw.trim().toIntOrNull() ?: return null
                else -> return null
            }
            return if (parsed >= 0) parsed else null
        }

        private fun optNullableNonNegativeLong(obj: JSONObject, key: String): Long? {
            if (!obj.has(key) || obj.isNull(key)) return null
            val raw = obj.opt(key) ?: return null
            val parsed = when (raw) {
                is Long -> raw
                is Int -> raw.toLong()
                is Short -> raw.toLong()
                is Byte -> raw.toLong()
                is Double -> if (raw.isFinite() && raw >= 0.0 && raw <= Long.MAX_VALUE.toDouble()) raw.roundToLong() else return null
                is Float -> if (raw.isFinite() && raw >= 0f && raw <= Long.MAX_VALUE.toFloat()) raw.toDouble().roundToLong() else return null
                is String -> {
                    val trimmed = raw.trim()
                    trimmed.toLongOrNull()
                        ?: trimmed.toDoubleOrNull()
                            ?.takeIf { it.isFinite() && it >= 0.0 && it <= Long.MAX_VALUE.toDouble() }
                            ?.roundToLong()
                        ?: return null
                }
                else -> return null
            }
            return if (parsed >= 0L) parsed else null
        }

        private fun optNullableNonNegativeDouble(obj: JSONObject, key: String): Double? {
            if (!obj.has(key) || obj.isNull(key)) return null
            val raw = obj.opt(key) ?: return null
            val parsed = when (raw) {
                is Number -> raw.toDouble()
                is String -> raw.trim().toDoubleOrNull() ?: return null
                else -> return null
            }
            return if (parsed.isFinite() && parsed >= 0.0) parsed else null
        }
    }
}
