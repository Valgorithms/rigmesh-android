package org.valgorithms.rigmesh.agent

import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.protocol.Frame
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.AiAutonomyTier
import org.valgorithms.rigmesh.security.AndroidAppPrefs
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.service.KeepAwakeLeasePolicy
import java.io.File
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Base64
import kotlin.math.roundToInt

/**
 * Pure-JVM testable RM01 `agent_*` RPC handler for Android host nodes.
 * Uses `agent_error` (never top-level `error`) so PHP `TcpTransportClient`
 * resolves denied/failed replies immediately without spurious UDP fallback.
 */
class AndroidAgentControlHandler(
    private val localPeerId: String,
    private val baseDir: File,
    private val nodeStore: PersistentNodeStore,
    private val auditLogger: AgentAuditLogger,
    private val trustStoreProvider: () -> TrustStore,
    private val displaySizeProvider: () -> Pair<Int, Int> = { 1080 to 2400 },
    private val screenshotProvider: (Int, Int) -> JSONObject = { _, _ ->
        JSONObject().put("ok", false).put("agent_error", "Screenshot provider unavailable.").put("provenance", "untested")
    },
    private val uiTreeProvider: (Int, Boolean) -> JSONObject = { _, _ ->
        JSONObject().put("ok", false).put("agent_error", "UI tree provider unavailable.").put("provenance", "untested")
    },
    private val uiActionProvider: (String, String, String?) -> Boolean = { _, _, _ -> false },
    private val tapProvider: (Float, Float, Boolean) -> Boolean = { _, _, _ -> false },
    private val dragProvider: (Float, Float, Float, Float, Long) -> Boolean = { _, _, _, _, _ -> false },
    private val scrollProvider: (Int, Int) -> Boolean = { _, _ -> false },
    private val typeTextProvider: (String) -> Boolean = { false },
    private val navProvider: (String) -> Boolean = { false },
    private val clipboardGetProvider: () -> String? = { null },
    private val clipboardSetProvider: (String) -> Boolean = { false },
    private val listAppsProvider: () -> JSONArray = { JSONArray() },
    private val launchAppProvider: (String) -> Boolean = { false },
    private val openUrlProvider: (String) -> Boolean = { false },
    private val accessibilityReadyProvider: () -> Boolean = { false },
    private val onEmergencyStopChanged: (Boolean) -> Unit = {},
    private val keepAwakeStatusProvider: () -> JSONObject = {
        JSONObject()
            .put("active", false)
            .put("pref_enabled", false)
            .put("lease_remaining_sec", 0L)
    },
    private val keepAwakeControlProvider: (Boolean, Int) -> JSONObject = { enabled, durationSec ->
        JSONObject()
            .put("ok", true)
            .put("keep_awake_active", enabled)
            .put("duration_seconds", if (enabled) durationSec else 0)
            .put("provenance", "measured")
    },
) {
    private val workspaceRoot: File = File(baseDir, "agent-workspace")

    fun workspaceRootPath(): File = workspaceRoot

    fun handleFrame(frame: Frame, remotePeerId: String): Frame {
        val op = frame.header.optString("op", "")
        val args = frame.header.optJSONObject("args") ?: JSONObject()
        val peer = trustStoreProvider().get(remotePeerId)
        val prefs = nodeStore.loadAppPrefs()

        val decision = AgentPolicy.authorize(
            peer = peer,
            op = op,
            activeTier = prefs.aiAutonomyTier,
            emergencyStopped = prefs.agentEmergencyStopped,
            uiTreeEnabled = prefs.agentUiTreeEnabled,
            allowClipboard = prefs.agentAllowClipboard,
            args = args,
        )

        val skipAuditOnSuccess = op == "agent_audit_tail" || op == "agent_audit_verify"
        if (!decision.allowed) {
            safeRecord(remotePeerId, op, prefs.aiAutonomyTier, false, decision.reason, args)
            return Frame(
                JSONObject()
                    .put("ok", false)
                    .put("agent_error", decision.reason)
                    .put("required_tier", decision.requiredTier.wireValue)
                    .put("active_tier", prefs.aiAutonomyTier.wireValue),
            )
        }

        val result = try {
            dispatch(op, args, prefs)
        } catch (e: IllegalArgumentException) {
            val msg = PrivacySanitizer.sanitizeString(e.message ?: "invalid arguments")
            safeRecord(remotePeerId, op, prefs.aiAutonomyTier, false, msg, args)
            return Frame(JSONObject().put("ok", false).put("agent_error", msg))
        } catch (e: SecurityException) {
            val msg = PrivacySanitizer.sanitizeString(e.message ?: "security policy violation")
            safeRecord(remotePeerId, op, prefs.aiAutonomyTier, false, msg, args)
            return Frame(JSONObject().put("ok", false).put("agent_error", msg))
        } catch (e: Exception) {
            val msg = PrivacySanitizer.sanitizeString(e.message ?: "agent operation failed")
            safeRecord(remotePeerId, op, prefs.aiAutonomyTier, false, msg, args)
            return Frame(JSONObject().put("ok", false).put("agent_error", msg))
        }

        // Convert any internal 'error' key to 'agent_error' so TCP transport resolves cleanly.
        if (result.has("error")) {
            val errVal = result.optString("error", "")
            result.remove("error")
            if (errVal.isNotEmpty() && !result.has("agent_error")) {
                result.put("agent_error", errVal)
            }
        }

        val ok = result.optBoolean("ok", true)
        val prov = result.optString("provenance", "measured")
        if (!skipAuditOnSuccess) {
            val reason = if (ok) "ok" else result.optString("agent_error", "failed")
            safeRecord(remotePeerId, op, prefs.aiAutonomyTier, ok, reason, args, prov)
        }

        return Frame(result)
    }

    private fun dispatch(op: String, args: JSONObject, prefs: AndroidAppPrefs): JSONObject = when (op) {
        "agent_info" -> JSONObject()
            .put("ok", true)
            .put("peer_id", localPeerId)
            .put("os_env", "android")
            .put("ai_autonomy_tier", prefs.aiAutonomyTier.wireValue)
            .put("emergency_stopped", prefs.agentEmergencyStopped)
            .put("accessibility_ready", accessibilityReadyProvider())
            .put("ui_tree_enabled", prefs.agentUiTreeEnabled)
            .put("allow_clipboard", prefs.agentAllowClipboard)
            .put("keep_awake", keepAwakeStatusProvider())
            .put(
                "supports",
                JSONObject()
                    .put("screenshot", true)
                    .put("ui_tree", prefs.agentUiTreeEnabled)
                    .put("input_hid", true)
                    .put("clipboard", prefs.agentAllowClipboard)
                    .put("keep_awake", true)
                    .put("windows", false)
                    .put("apps", true)
                    .put("files", true)
                    .put("exec", false)
                    .put("audio", false),
            )
            .put("provenance", "measured")

        "agent_estop" -> {
            val stopped = if (args.has("stopped")) args.optBoolean("stopped", true) else true
            nodeStore.updateAppPrefs { it.copy(agentEmergencyStopped = stopped) }
            onEmergencyStopChanged(stopped)
            JSONObject()
                .put("ok", true)
                .put("peer_id", localPeerId)
                .put("emergency_stopped", stopped)
                .put("provenance", "measured")
        }

        "agent_screenshot" -> {
            val maxW = args.optInt("max_width", 1080).coerceIn(320, 1920)
            val quality = args.optInt("quality", 75).coerceIn(30, 90)
            screenshotProvider(maxW, quality)
        }

        "agent_ui_tree" -> {
            val maxNodes = args.optInt("max_nodes", 150).coerceIn(10, 500)
            val includeInvisible = args.optBoolean("include_invisible", false)
            uiTreeProvider(maxNodes, includeInvisible)
        }

        "agent_ui_action" -> {
            val nodeId = args.optString("node_id", "").trim()
            val action = args.optString("action", "").trim().lowercase()
            require(nodeId.isNotEmpty() && action.isNotEmpty()) { "node_id and action are required." }
            val text = if (args.has("text")) args.optString("text", "") else null
            val ok = uiActionProvider(nodeId, action, text)
            JSONObject()
                .put("ok", ok)
                .put("node_id", nodeId)
                .put("action", action)
                .apply { if (!ok) put("agent_error", "UI node action failed or Accessibility disabled.") }
                .put("provenance", "measured")
        }

        "agent_click", "agent_move" -> {
            val (px, py) = resolveScreenPoint(
                x = args.optDouble("x", 0.0),
                y = args.optDouble("y", 0.0),
                screenW = args.optInt("screen_width", 0),
                screenH = args.optInt("screen_height", 0),
                normalized = args.optBoolean("normalized", false),
            )
            if (op == "agent_move") {
                JSONObject()
                    .put("ok", true)
                    .put("x_px", px.roundToInt())
                    .put("y_px", py.roundToInt())
                    .put("note", "android uses touch taps instead of a persistent hover cursor")
                    .put("provenance", "measured")
            } else {
                val isDouble = args.optBoolean("double", false)
                val ok = tapProvider(px, py, isDouble)
                JSONObject()
                    .put("ok", ok)
                    .put("x_px", px.roundToInt())
                    .put("y_px", py.roundToInt())
                    .put("clicks", if (isDouble) 2 else 1)
                    .apply { if (!ok) put("agent_error", "Touch gesture failed or Accessibility disabled.") }
                    .put("provenance", "measured")
            }
        }

        "agent_drag" -> {
            val screenW = args.optInt("screen_width", 0)
            val screenH = args.optInt("screen_height", 0)
            val norm = args.optBoolean("normalized", false)
            val (x1, y1) = resolveScreenPoint(args.optDouble("from_x", 0.0), args.optDouble("from_y", 0.0), screenW, screenH, norm)
            val (x2, y2) = resolveScreenPoint(args.optDouble("to_x", 0.0), args.optDouble("to_y", 0.0), screenW, screenH, norm)
            val steps = args.optInt("steps", 8).coerceIn(1, 60)
            val durationMs = (steps * 35L).coerceIn(120L, 1200L)
            val ok = dragProvider(x1, y1, x2, y2, durationMs)
            JSONObject()
                .put("ok", ok)
                .put("duration_ms", durationMs)
                .apply { if (!ok) put("agent_error", "Drag gesture failed or Accessibility disabled.") }
                .put("provenance", "measured")
        }

        "agent_scroll" -> {
            val dx = args.optInt("dx", 0).coerceIn(-1200, 1200)
            val dy = args.optInt("dy", 0).coerceIn(-1200, 1200)
            val ok = scrollProvider(dx, dy)
            JSONObject()
                .put("ok", ok)
                .put("wheel_x", dx)
                .put("wheel_y", dy)
                .apply { if (!ok) put("agent_error", "Scroll gesture failed or Accessibility disabled.") }
                .put("provenance", "measured")
        }

        "agent_type_text" -> {
            val text = args.optString("text", "")
            require(text.toByteArray(StandardCharsets.UTF_8).size <= MAX_TEXT_BYTES) { "text exceeds 4096-byte limit." }
            val ok = typeTextProvider(text)
            JSONObject()
                .put("ok", ok)
                .put("typed_bytes", text.toByteArray(StandardCharsets.UTF_8).size)
                .apply { if (!ok) put("agent_error", "Text input failed (ensure an input field is focused and Accessibility enabled).") }
                .put("provenance", "measured")
        }

        "agent_android_nav" -> {
            val action = args.optString("action", "").trim().lowercase()
            require(action in setOf("back", "home", "recents", "notifications", "quick_settings")) {
                "Unsupported Android nav action '$action'."
            }
            val ok = navProvider(action)
            JSONObject()
                .put("ok", ok)
                .put("action", action)
                .apply { if (!ok) put("agent_error", "Global nav action failed or Accessibility disabled.") }
                .put("provenance", "measured")
        }

        "agent_clipboard_get" -> {
            val text = clipboardGetProvider()
            if (text == null) {
                JSONObject().put("ok", false).put("agent_error", "Clipboard unavailable or empty.").put("provenance", "measured")
            } else {
                val bytes = text.toByteArray(StandardCharsets.UTF_8)
                val capped = if (bytes.size > MAX_CLIPBOARD_BYTES) String(bytes, 0, MAX_CLIPBOARD_BYTES, StandardCharsets.UTF_8) else text
                JSONObject()
                    .put("ok", true)
                    .put("text", capped)
                    .put("bytes", capped.toByteArray(StandardCharsets.UTF_8).size)
                    .put("truncated", bytes.size > MAX_CLIPBOARD_BYTES)
                    .put("provenance", "measured")
            }
        }

        "agent_clipboard_set" -> {
            val text = args.optString("text", "")
            val bytes = text.toByteArray(StandardCharsets.UTF_8)
            require(bytes.size <= MAX_CLIPBOARD_BYTES) { "Clipboard text exceeds 65536-byte limit." }
            val ok = clipboardSetProvider(text)
            JSONObject()
                .put("ok", ok)
                .put("bytes", bytes.size)
                .apply { if (!ok) put("agent_error", "Clipboard write failed.") }
                .put("provenance", "measured")
        }

        "agent_apps_list" -> {
            val apps = listAppsProvider()
            JSONObject()
                .put("ok", true)
                .put("apps", apps)
                .put("count", apps.length())
                .put("provenance", "measured")
        }

        "agent_launch_app" -> {
            val app = args.optString("app", "").trim()
            require(app.isNotEmpty() && app.length <= 256) { "Invalid app package name." }
            val ok = launchAppProvider(app)
            JSONObject()
                .put("ok", ok)
                .put("app", app)
                .apply { if (!ok) put("agent_error", "App launch failed or package not found.") }
                .put("provenance", "measured")
        }

        "agent_open_url" -> {
            val url = args.optString("url", "").trim()
            val scheme = try {
                URI(url).scheme?.lowercase().orEmpty()
            } catch (_: Exception) {
                ""
            }
            require(scheme == "http" || scheme == "https") { "Only valid http:// or https:// URLs are allowed." }
            val ok = openUrlProvider(url)
            JSONObject()
                .put("ok", ok)
                .put("url", url)
                .apply { if (!ok) put("agent_error", "Failed to open URL.") }
                .put("provenance", "measured")
        }

        "agent_keep_awake" -> {
            val enabled = if (args.has("enabled")) args.optBoolean("enabled", true) else true
            val requested = args.optLong("duration_seconds", KeepAwakeLeasePolicy.DEFAULT_LEASE_SECONDS.toLong())
            val clamped = if (enabled) KeepAwakeLeasePolicy.clampLeaseSeconds(requested) else 0
            keepAwakeControlProvider(enabled, clamped)
        }

        "agent_file_list" -> fileList(args.optString("path", ""))
        "agent_file_read" -> fileRead(args.optString("path", ""), args.optBoolean("base64", false))
        "agent_file_write" -> fileWrite(args.optString("path", ""), args.optString("content", ""), args.optBoolean("base64", false))
        "agent_file_delete" -> fileDelete(args.optString("path", ""))

        "agent_audit_tail" -> JSONObject()
            .put("ok", true)
            .put("entries", auditLogger.tail(args.optInt("limit", 50)))
            .put("provenance", "measured")

        "agent_audit_verify" -> auditLogger.verify()

        "agent_hotkey",
        "agent_windows_list",
        "agent_window_focus",
        "agent_exec",
        "agent_audio_control",
        -> JSONObject()
            .put("ok", false)
            .put("agent_error", "Operation '$op' is only supported on Desktop (Windows/Linux) hosts.")
            .put("provenance", "untested")

        "agent_audio_state" -> JSONObject()
            .put("ok", false)
            .put("available", false)
            .put("agent_error", "Audio mixer state is only exposed on Desktop hosts.")
            .put("provenance", "untested")

        else -> JSONObject()
            .put("ok", false)
            .put("agent_error", "unsupported agent op: $op")
    }

    private fun resolveScreenPoint(
        x: Double,
        y: Double,
        screenW: Int,
        screenH: Int,
        normalized: Boolean,
    ): Pair<Float, Float> {
        val (dw, dh) = displaySizeProvider()
        val effW = dw.coerceAtLeast(1).toDouble()
        val effH = dh.coerceAtLeast(1).toDouble()
        return if (normalized) {
            (x.coerceIn(0.0, 1.0) * (effW - 1.0)).toFloat() to (y.coerceIn(0.0, 1.0) * (effH - 1.0)).toFloat()
        } else if (screenW > 1 && screenH > 1) {
            val nx = (x / (screenW - 1).toDouble()).coerceIn(0.0, 1.0)
            val ny = (y / (screenH - 1).toDouble()).coerceIn(0.0, 1.0)
            (nx * (effW - 1.0)).toFloat() to (ny * (effH - 1.0)).toFloat()
        } else if (x > effW || y > effH) {
            // Treat 0..65535 HID coordinates.
            ((x.coerceIn(0.0, 65535.0) / 65535.0) * (effW - 1.0)).toFloat() to
                ((y.coerceIn(0.0, 65535.0) / 65535.0) * (effH - 1.0)).toFloat()
        } else {
            x.coerceIn(0.0, effW - 1.0).toFloat() to y.coerceIn(0.0, effH - 1.0).toFloat()
        }
    }

    private fun ensureWorkspaceRoot(): File {
        if (Files.isSymbolicLink(workspaceRoot.toPath())) {
            throw SecurityException("Refusing symlinked agent workspace root.")
        }
        if (!workspaceRoot.exists()) {
            workspaceRoot.mkdirs()
        }
        return workspaceRoot.canonicalFile
    }

    private fun normalizeRelativePath(raw: String): String {
        require(!raw.contains('\u0000')) { "Path contains null byte." }
        val norm = raw.replace('\\', '/').trim()
        if (norm.isEmpty() || norm == ".") return ""
        require(!norm.startsWith('/') && !Regex("^[a-zA-Z]:").containsMatchIn(norm)) {
            "Absolute paths are not permitted inside agent workspace."
        }
        val parts = mutableListOf<String>()
        for (seg in norm.split('/')) {
            if (seg.isEmpty() || seg == ".") continue
            require(seg != "..") { "Path traversal (..) is not permitted." }
            parts.add(seg)
        }
        return parts.joinToString("/")
    }

    private fun resolveJailedFile(root: File, relPath: String, mustExist: Boolean): File {
        val norm = normalizeRelativePath(relPath)
        if (norm.isEmpty()) return root
        val rootPath = root.canonicalPath
        val prefix = if (rootPath.endsWith(File.separator)) rootPath else rootPath + File.separator
        var cursor = root
        val segments = norm.split('/')
        for ((idx, seg) in segments.withIndex()) {
            cursor = File(cursor, seg)
            if (Files.isSymbolicLink(cursor.toPath())) {
                throw SecurityException("Symlinks are not permitted inside agent workspace.")
            }
            if (cursor.exists()) {
                val real = cursor.canonicalPath
                if (real != rootPath && !real.startsWith(prefix)) {
                    throw SecurityException("Resolved path escapes agent workspace.")
                }
            } else if (mustExist && idx == segments.lastIndex) {
                throw IllegalArgumentException("Path does not exist in agent workspace.")
            }
        }
        return cursor
    }

    private fun fileList(relPath: String): JSONObject {
        val root = ensureWorkspaceRoot()
        val target = resolveJailedFile(root, relPath, mustExist = true)
        require(target.isDirectory) { "Target path is not a directory." }
        val entries = JSONArray()
        val children = target.listFiles()?.sortedBy { it.name } ?: emptyList()
        for (child in children) {
            if (Files.isSymbolicLink(child.toPath())) continue
            entries.put(
                JSONObject()
                    .put("name", child.name)
                    .put("type", if (child.isDirectory) "dir" else "file")
                    .put("size", if (child.isFile) child.length() else 0L)
                    .put("mtime_unix", child.lastModified() / 1000L),
            )
            if (entries.length() >= 500) break
        }
        return JSONObject()
            .put("ok", true)
            .put("path", normalizeRelativePath(relPath))
            .put("entries", entries)
            .put("count", entries.length())
            .put("provenance", "measured")
    }

    private fun fileRead(relPath: String, asBase64: Boolean): JSONObject {
        val root = ensureWorkspaceRoot()
        val target = resolveJailedFile(root, relPath, mustExist = true)
        require(target.isFile) { "Target file does not exist." }
        require(target.length() <= MAX_FILE_BYTES.toLong()) { "File exceeds 512 KB read limit." }
        val bytes = target.readBytes()
        val content = if (asBase64) Base64.getEncoder().encodeToString(bytes) else String(bytes, StandardCharsets.UTF_8)
        return JSONObject()
            .put("ok", true)
            .put("path", normalizeRelativePath(relPath))
            .put("size", bytes.size)
            .put("encoding", if (asBase64) "base64" else "utf8")
            .put("content", content)
            .put("sha256", sha256Hex(bytes))
            .put("provenance", "measured")
    }

    private fun fileWrite(relPath: String, content: String, isBase64: Boolean): JSONObject {
        val norm = normalizeRelativePath(relPath)
        require(norm.isNotEmpty()) { "A relative file path is required." }
        val bytes = if (isBase64) {
            try {
                Base64.getDecoder().decode(content)
            } catch (_: Exception) {
                throw IllegalArgumentException("Invalid base64 file content.")
            }
        } else {
            content.toByteArray(StandardCharsets.UTF_8)
        }
        require(bytes.size <= MAX_FILE_BYTES) { "File content exceeds 512 KB write limit." }

        val root = ensureWorkspaceRoot()
        val target = resolveJailedFile(root, norm, mustExist = false)
        val parent = target.parentFile
        if (parent != null && !parent.exists()) {
            parent.mkdirs()
        }
        if (parent != null) {
            val realParent = parent.canonicalPath
            val rootPath = root.canonicalPath
            val prefix = if (rootPath.endsWith(File.separator)) rootPath else rootPath + File.separator
            if (realParent != rootPath && !realParent.startsWith(prefix)) {
                throw SecurityException("Resolved path escapes agent workspace.")
            }
        }
        val tmp = File(target.parentFile, "${target.name}.tmp.${System.nanoTime()}")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(target)) {
            target.writeBytes(bytes)
            tmp.delete()
        }
        target.setReadable(false, false)
        target.setWritable(false, false)
        target.setReadable(true, true)
        target.setWritable(true, true)
        return JSONObject()
            .put("ok", true)
            .put("path", norm)
            .put("size", bytes.size)
            .put("sha256", sha256Hex(bytes))
            .put("provenance", "measured")
    }

    private fun fileDelete(relPath: String): JSONObject {
        val norm = normalizeRelativePath(relPath)
        require(norm.isNotEmpty()) { "Refusing to delete workspace root." }
        val root = ensureWorkspaceRoot()
        val target = resolveJailedFile(root, norm, mustExist = true)
        val deleted = target.delete()
        require(deleted) { "Failed deleting workspace file or non-empty directory." }
        return JSONObject()
            .put("ok", true)
            .put("path", norm)
            .put("deleted", true)
            .put("provenance", "measured")
    }

    private fun safeRecord(
        actorPeerId: String,
        op: String,
        tier: AiAutonomyTier,
        allowed: Boolean,
        reason: String,
        args: JSONObject,
        provenance: String = "measured",
    ) {
        try {
            auditLogger.record(actorPeerId, op, tier, allowed, reason, args, provenance)
        } catch (_: Exception) {
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(64)
        for (b in digest) sb.append("%02x".format(b))
        return sb.toString()
    }

    companion object {
        const val MAX_TEXT_BYTES = 4096
        const val MAX_CLIPBOARD_BYTES = 65_536
        const val MAX_FILE_BYTES = 524_288
    }
}
