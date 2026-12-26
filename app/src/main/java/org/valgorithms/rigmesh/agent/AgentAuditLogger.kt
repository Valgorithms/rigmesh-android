package org.valgorithms.rigmesh.agent

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.AiAutonomyTier
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.MessageDigest
import java.util.TreeMap

/**
 * Append-only SHA-256 hash-chained JSONL audit logger (`rigmesh.agent_audit.v1`).
 *
 * Uses a deterministic JSON serializer with exact PHP key ordering, unescaped slashes,
 * and `[]` for empty `args_summary` so PHP `RigmeshMcpServer::verifyAuditEntries()`
 * and `verifyAuditFile()` verify Kotlin-generated entries identically.
 */
class AgentAuditLogger(baseDirOrFile: File) {
    private val auditFile: File = if (baseDirOrFile.name.lowercase().endsWith(".jsonl")) {
        baseDirOrFile
    } else {
        File(baseDirOrFile, "agent_audit.jsonl")
    }
    private val lock = Any()

    fun filePath(): File = auditFile

    fun record(
        actorPeerId: String,
        op: String,
        tierActive: AiAutonomyTier,
        allowed: Boolean,
        reason: String = "",
        args: JSONObject = JSONObject(),
        provenance: String = "measured",
        tsUnixOverride: Long? = null,
    ): JSONObject = synchronized(lock) {
        if (Files.isSymbolicLink(auditFile.toPath())) {
            throw SecurityException("Refusing to append to symlinked agent audit log.")
        }
        val parent = auditFile.parentFile
        if (parent != null && !parent.exists()) {
            parent.mkdirs()
        }

        val prevHash = readLastHashLocked()
        val tsUnix = tsUnixOverride ?: (System.currentTimeMillis() / 1000L)
        val cleanActor = PrivacySanitizer.sanitizeString(actorPeerId.trim().take(128))
        val cleanOp = PrivacySanitizer.sanitizeString(op.trim().take(64))
        val cleanReason = PrivacySanitizer.sanitizeString(reason.trim().take(256))
        val cleanProv = if (provenance in VALID_PROVENANCE) provenance else "measured"
        val argsSummary = summarizeArgs(args)

        val payloadWithoutHash = serializeEntryWithoutHash(
            schema = SCHEMA,
            prevHash = prevHash,
            tsUnix = tsUnix,
            actorPeerId = cleanActor,
            op = cleanOp,
            tierActive = tierActive.wireValue,
            allowed = allowed,
            reason = cleanReason,
            argsSummary = argsSummary,
            provenance = cleanProv,
        )
        val hash = sha256Hex(payloadWithoutHash)
        val fullLine = payloadWithoutHash.dropLast(1) + ",\"hash\":${jsonString(hash)}}"

        auditFile.appendText(fullLine + "\n", StandardCharsets.UTF_8)
        auditFile.setReadable(false, false)
        auditFile.setWritable(false, false)
        auditFile.setReadable(true, true)
        auditFile.setWritable(true, true)

        return JSONObject(fullLine)
    }

    fun tail(limit: Int = 50): JSONArray = synchronized(lock) {
        val clamped = limit.coerceIn(1, 500)
        val out = JSONArray()
        if (!auditFile.isFile || Files.isSymbolicLink(auditFile.toPath())) {
            return out
        }
        val lines = auditFile.readLines(StandardCharsets.UTF_8).filter { it.isNotBlank() }
        val slice = if (lines.size > clamped) lines.subList(lines.size - clamped, lines.size) else lines
        for (line in slice) {
            try {
                out.put(JSONObject(line))
            } catch (_: Exception) {
            }
        }
        out
    }

    fun verify(): JSONObject = synchronized(lock) {
        if (!auditFile.exists() && !Files.isSymbolicLink(auditFile.toPath())) {
            return JSONObject()
                .put("ok", true)
                .put("verified", true)
                .put("entry_count", 0)
                .put("chain_checked", false)
                .put("errors", JSONArray())
                .put("provenance", "measured")
        }
        if (Files.isSymbolicLink(auditFile.toPath())) {
            return JSONObject()
                .put("ok", true)
                .put("verified", false)
                .put("entry_count", 0)
                .put("chain_checked", false)
                .put("errors", JSONArray().put("Refusing symlink audit file."))
                .put("provenance", "measured")
        }

        val lines = auditFile.readLines(StandardCharsets.UTF_8).filter { it.isNotBlank() }
        val errors = JSONArray()
        var prevHash = ZERO_HASH
        var chainChecked = false

        for ((idx, line) in lines.withIndex()) {
            val obj = try {
                JSONObject(line)
            } catch (_: Exception) {
                errors.put("line $idx: malformed JSON")
                break
            }
            chainChecked = true
            val declaredPrev = obj.optString("prev_hash", "")
            if (declaredPrev.isNotEmpty() && declaredPrev != prevHash) {
                errors.put("entry $idx: prev_hash mismatch")
                break
            }
            val declaredHash = obj.optString("hash", "")
            val summaryMap = extractSummaryMap(obj.opt("args_summary"))
            val canonical = serializeEntryWithoutHash(
                schema = obj.optString("schema", SCHEMA),
                prevHash = declaredPrev,
                tsUnix = obj.optLong("ts_unix", 0L),
                actorPeerId = obj.optString("actor_peer_id", ""),
                op = obj.optString("op", ""),
                tierActive = obj.optString("tier_active", "off"),
                allowed = obj.optBoolean("allowed", false),
                reason = obj.optString("reason", ""),
                argsSummary = summaryMap,
                provenance = obj.optString("provenance", "measured"),
            )
            val expectedHash = sha256Hex(canonical)
            if (declaredHash.isEmpty() || declaredHash != expectedHash) {
                errors.put("entry $idx: hash mismatch")
                break
            }
            prevHash = declaredHash
        }

        JSONObject()
            .put("ok", true)
            .put("verified", errors.length() == 0)
            .put("entry_count", lines.size)
            .put("chain_checked", chainChecked)
            .put("errors", errors)
            .put("provenance", "measured")
    }

    private fun readLastHashLocked(): String {
        if (!auditFile.isFile || auditFile.length() <= 0L) {
            return ZERO_HASH
        }
        return try {
            val lastLine = auditFile.readLines(StandardCharsets.UTF_8).lastOrNull { it.isNotBlank() }
                ?: return ZERO_HASH
            val hash = JSONObject(lastLine).optString("hash", "")
            if (hash.length == 64) hash else ZERO_HASH
        } catch (_: Exception) {
            ZERO_HASH
        }
    }

    companion object {
        const val SCHEMA = "rigmesh.agent_audit.v1"
        private val ZERO_HASH = "0".repeat(64)
        private val VALID_PROVENANCE = setOf("measured", "simulated", "untested")
        private val SENSITIVE_LENGTH_ONLY_KEYS = setOf(
            "text",
            "content",
            "content_b64",
            "image_b64",
            "data",
            "clipboard",
            "clipboard_bytes",
            "clipboard_b64",
            "password",
            "token",
            "secret",
        )
        private val PATH_KEYS = setOf(
            "path",
            "cwd",
            "local_path",
            "host_path",
            "root_path",
            "file_path",
            "absolute_path",
        )

        fun summarizeArgs(args: JSONObject): TreeMap<String, Any?> {
            val map = TreeMap<String, Any?>()
            val keys = args.keys()
            while (keys.hasNext()) {
                val rawKey = keys.next() ?: continue
                val lk = rawKey.trim().lowercase()
                if (lk.isEmpty()) continue
                val value = args.opt(rawKey)
                if (lk in SENSITIVE_LENGTH_ONLY_KEYS) {
                    val len = when (value) {
                        is String -> value.toByteArray(StandardCharsets.UTF_8).size
                        is JSONArray -> value.length()
                        is JSONObject -> value.length()
                        else -> 0
                    }
                    map["${lk}_bytes"] = len
                    continue
                }
                if (lk in PATH_KEYS) {
                    val str = value as? String ?: ""
                    map["${lk}_len"] = str.toByteArray(StandardCharsets.UTF_8).size
                    if (str.isNotEmpty() && !str.contains(':') && !str.startsWith('/') && !str.startsWith('\\')) {
                        map["${lk}_rel"] = str.replace('\\', '/').take(128)
                    }
                    continue
                }
                when (value) {
                    null, JSONObject.NULL -> map[lk] = null
                    is Boolean, is Int, is Long, is Double -> map[lk] = value
                    is Number -> map[lk] = value.toDouble()
                    is String -> map[lk] = PrivacySanitizer.sanitizeString(value.take(120))
                    is JSONArray -> map["${lk}_count"] = value.length()
                    is JSONObject -> map["${lk}_count"] = value.length()
                }
            }
            return map
        }

        private fun extractSummaryMap(raw: Any?): TreeMap<String, Any?> {
            val map = TreeMap<String, Any?>()
            if (raw is JSONObject) {
                val keys = raw.keys()
                while (keys.hasNext()) {
                    val k = keys.next() ?: continue
                    val v = raw.opt(k)
                    map[k] = if (v === JSONObject.NULL) null else v
                }
            }
            return map
        }

        private fun serializeEntryWithoutHash(
            schema: String,
            prevHash: String,
            tsUnix: Long,
            actorPeerId: String,
            op: String,
            tierActive: String,
            allowed: Boolean,
            reason: String,
            argsSummary: TreeMap<String, Any?>,
            provenance: String,
        ): String {
            val sb = StringBuilder(256)
            sb.append('{')
            sb.append("\"schema\":").append(jsonString(schema))
            sb.append(",\"prev_hash\":").append(jsonString(prevHash))
            sb.append(",\"ts_unix\":").append(tsUnix)
            sb.append(",\"actor_peer_id\":").append(jsonString(actorPeerId))
            sb.append(",\"op\":").append(jsonString(op))
            sb.append(",\"tier_active\":").append(jsonString(tierActive))
            sb.append(",\"allowed\":").append(if (allowed) "true" else "false")
            sb.append(",\"reason\":").append(jsonString(reason))
            sb.append(",\"args_summary\":").append(serializeSummary(argsSummary))
            sb.append(",\"provenance\":").append(jsonString(provenance))
            sb.append('}')
            return sb.toString()
        }

        private fun serializeSummary(map: TreeMap<String, Any?>): String {
            if (map.isEmpty()) {
                // Match PHP json_encode([]) so cross-runtime SHA-256 verification matches identically.
                return "[]"
            }
            val sb = StringBuilder(64)
            sb.append('{')
            var first = true
            for ((k, v) in map) {
                if (!first) sb.append(',')
                first = false
                sb.append(jsonString(k)).append(':').append(jsonValue(v))
            }
            sb.append('}')
            return sb.toString()
        }

        private fun jsonValue(v: Any?): String = when (v) {
            null -> "null"
            is Boolean -> if (v) "true" else "false"
            is Int, is Long -> v.toString()
            is Double -> {
                if (v.isNaN() || v.isInfinite()) {
                    "null"
                } else if (v == Math.rint(v) && Math.abs(v) < 1e15) {
                    v.toLong().toString()
                } else {
                    v.toString()
                }
            }
            is Number -> v.toString()
            else -> jsonString(v.toString())
        }

        /**
         * Encodes a JSON string matching PHP `JSON_UNESCAPED_SLASHES` (never escapes `/`).
         */
        private fun jsonString(s: String): String {
            val sb = StringBuilder(s.length + 2)
            sb.append('"')
            for (ch in s) {
                when (ch) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    else -> {
                        if (ch.code < 0x20) {
                            sb.append("\\u%04x".format(ch.code))
                        } else {
                            sb.append(ch)
                        }
                    }
                }
            }
            sb.append('"')
            return sb.toString()
        }

        private fun sha256Hex(input: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(StandardCharsets.UTF_8))
            val sb = StringBuilder(64)
            for (b in digest) {
                sb.append("%02x".format(b))
            }
            return sb.toString()
        }
    }
}
