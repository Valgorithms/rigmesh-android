package org.valgorithms.rigmesh.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Bitmap
import android.graphics.Path
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.view.Display
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.peripherals.AndroidGlobalAction
import org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.math.roundToInt

/**
 * Opt-in AccessibilityService dispatching remote gestures, global navigation,
 * and — only when explicitly enabled in device preferences — UI node inspection,
 * semantic node actions, focused-field text input, and API 30+ screenshots.
 */
class RigmeshInputAccessibilityService : AccessibilityService() {

    @Volatile private var cachedNodes: Map<String, AccessibilityNodeInfo> = emptyMap()

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Passive event observation is intentionally disabled; UI inspection runs on demand only.
    }

    override fun onInterrupt() {
        cachedNodes = emptyMap()
    }

    override fun onDestroy() {
        cachedNodes = emptyMap()
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    private fun clearAccessibilityCacheIfSupported(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return false
        }
        return try {
            clearCache()
        } catch (_: Throwable) {
            false
        }
    }

    fun executeAction(action: TranslatedAndroidAction): Boolean {
        if (!remoteControlAllowed && !agentControlAllowed) {
            return false
        }
        return when (action) {
            is TranslatedAndroidAction.TouchStroke -> {
                if (action.points.isEmpty()) {
                    false
                } else {
                    val path = Path()
                    path.moveTo(action.points[0].x, action.points[0].y)
                    for (i in 1 until action.points.size) {
                        path.lineTo(action.points[i].x, action.points[i].y)
                    }
                    val stroke = GestureDescription.StrokeDescription(
                        path,
                        0L,
                        action.durationMs.coerceIn(45L, 1200L),
                    )
                    val gesture = GestureDescription.Builder().addStroke(stroke).build()
                    val callback = object : GestureResultCallback() {
                        override fun onCompleted(gestureDescription: GestureDescription?) {
                            clearAccessibilityCacheIfSupported()
                        }

                        override fun onCancelled(gestureDescription: GestureDescription?) {
                            clearAccessibilityCacheIfSupported()
                        }
                    }
                    dispatchGesture(gesture, callback, null)
                }
            }
            is TranslatedAndroidAction.GlobalNav -> {
                val globalId = when (action.action) {
                    AndroidGlobalAction.BACK -> GLOBAL_ACTION_BACK
                    AndroidGlobalAction.HOME -> GLOBAL_ACTION_HOME
                    AndroidGlobalAction.RECENTS -> GLOBAL_ACTION_RECENTS
                }
                performGlobalAction(globalId).also { ok ->
                    if (ok) clearAccessibilityCacheIfSupported()
                }
            }
            TranslatedAndroidAction.ReleaseAll -> true
        }
    }

    fun performNavAction(action: String): Boolean {
        if (!remoteControlAllowed && !agentControlAllowed) {
            return false
        }
        val globalId = when (action.trim().lowercase()) {
            "back" -> GLOBAL_ACTION_BACK
            "home" -> GLOBAL_ACTION_HOME
            "recents" -> GLOBAL_ACTION_RECENTS
            "notifications" -> GLOBAL_ACTION_NOTIFICATIONS
            "quick_settings" -> GLOBAL_ACTION_QUICK_SETTINGS
            else -> return false
        }
        return performGlobalAction(globalId).also { ok ->
            if (ok) clearAccessibilityCacheIfSupported()
        }
    }

    fun captureUiTree(maxNodes: Int = 150, includeInvisible: Boolean = false): JSONObject {
        if (!uiTreeAllowed) {
            return JSONObject().put("ok", false).put("agent_error", "UI tree inspection is disabled on this device.")
        }

        val nodesJson = JSONArray()
        val rect = Rect()
        val result = UiTreeRefreshStrategy.collectFreshNodes(
            maxNodes = maxNodes,
            includeInvisible = includeInvisible,
            clearCache = ::clearAccessibilityCacheIfSupported,
            readRoot = { rootInActiveWindow },
            refreshNode = { node ->
                try {
                    node.refresh()
                } catch (_: Throwable) {
                    false
                }
            },
            isVisible = { node -> node.isVisibleToUser },
            childrenOf = { node ->
                val childCount = node.childCount
                val children = ArrayList<AccessibilityNodeInfo>(childCount)
                for (i in 0 until childCount) {
                    node.getChild(i)?.let(children::add)
                }
                children
            },
            onNodeAccepted = { nodeId, node, depth ->
                node.getBoundsInScreen(rect)
                val boundsArr = JSONArray().put(rect.left).put(rect.top).put(rect.right).put(rect.bottom)

                nodesJson.put(
                    JSONObject()
                        .put("node_id", nodeId)
                        .put("depth", depth)
                        .put("class", node.className?.toString().orEmpty())
                        .put("view_id", node.viewIdResourceName.orEmpty())
                        .put("text", node.text?.toString()?.take(160).orEmpty())
                        .put("content_desc", node.contentDescription?.toString()?.take(160).orEmpty())
                        .put("bounds", boundsArr)
                        .put("clickable", node.isClickable)
                        .put("editable", node.isEditable)
                        .put("scrollable", node.isScrollable)
                        .put("enabled", node.isEnabled)
                        .put("focused", node.isFocused)
                        .put("selected", node.isSelected),
                )
            },
        ) ?: run {
            cachedNodes = emptyMap()
            return JSONObject().put("ok", false).put("agent_error", "No active window available for UI inspection.")
        }

        val (root, freshNodes) = result
        cachedNodes = freshNodes

        return JSONObject()
            .put("ok", true)
            .put("package", root.packageName?.toString().orEmpty())
            .put("count", nodesJson.length())
            .put("nodes", nodesJson)
            .put("provenance", "measured")
    }

    fun performUiNodeAction(nodeId: String, action: String, text: String? = null): Boolean {
        if (!uiTreeAllowed || (!remoteControlAllowed && !agentControlAllowed)) {
            return false
        }
        return UiTreeRefreshStrategy.performFreshNodeAction(
            nodes = cachedNodes,
            nodeId = nodeId,
            refreshNode = { node ->
                try {
                    node.refresh()
                } catch (_: Throwable) {
                    false
                }
            },
            executeAction = { node ->
                when (action.trim().lowercase()) {
                    "click" -> node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                    "long_click" -> node.performAction(AccessibilityNodeInfo.ACTION_LONG_CLICK)
                    "scroll_forward" -> node.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
                    "scroll_backward" -> node.performAction(AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD)
                    "focus" -> node.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
                    "set_text" -> {
                        val bundle = Bundle().apply {
                            putCharSequence(
                                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                                text.orEmpty(),
                            )
                        }
                        node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, bundle)
                    }
                    else -> false
                }
            },
            clearCache = ::clearAccessibilityCacheIfSupported,
        )
    }

    fun typeTextIntoFocusedField(text: String): Boolean {
        if (!remoteControlAllowed && !agentControlAllowed) {
            return false
        }
        clearAccessibilityCacheIfSupported()
        var root = rootInActiveWindow ?: return false
        if (!try { root.refresh() } catch (_: Throwable) { false }) {
            root = rootInActiveWindow ?: return false
            if (!try { root.refresh() } catch (_: Throwable) { false }) {
                return false
            }
        }
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        if (!try { focused.refresh() } catch (_: Throwable) { false }) {
            return false
        }
        val existing = focused.text?.toString().orEmpty()
        val combined = if (existing.isNotEmpty() && focused.isEditable) existing + text else text
        val bundle = Bundle().apply {
            putCharSequence(
                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                combined,
            )
        }
        return focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, bundle).also { ok ->
            if (ok) clearAccessibilityCacheIfSupported()
        }
    }

    fun takeAccessibilityScreenshot(maxWidth: Int = 1080, quality: Int = 75, timeoutMs: Long = 4000L): JSONObject {
        if (!screenshotAllowed) {
            return JSONObject()
                .put("ok", false)
                .put("agent_error", "Accessibility screenshots are disabled on this device.")
                .put("provenance", "untested")
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return JSONObject()
                .put("ok", false)
                .put("agent_error", "Accessibility takeScreenshot requires Android 11 (API 30) or higher.")
                .put("provenance", "untested")
        }

        val clampedWidth = maxWidth.coerceIn(320, 1920)
        val clampedQuality = quality.coerceIn(30, 90)
        val latch = CountDownLatch(1)
        var resultObj = JSONObject()
            .put("ok", false)
            .put("agent_error", "Screenshot timed out.")
            .put("provenance", "untested")

        takeScreenshot(
            Display.DEFAULT_DISPLAY,
            mainExecutor,
            object : TakeScreenshotCallback {
                override fun onSuccess(screenshot: ScreenshotResult) {
                    try {
                        val hwBuf = screenshot.hardwareBuffer
                        val wrapped = Bitmap.wrapHardwareBuffer(hwBuf, screenshot.colorSpace)
                        hwBuf.close()
                        if (wrapped == null) {
                            resultObj = JSONObject().put("ok", false).put("agent_error", "Failed to wrap hardware screenshot buffer.")
                            return
                        }
                        val sw = wrapped.copy(Bitmap.Config.ARGB_8888, false)
                        wrapped.recycle()
                        val scaled = if (sw.width > clampedWidth) {
                            val newH = (sw.height.toDouble() * clampedWidth.toDouble() / sw.width.toDouble()).roundToInt().coerceAtLeast(1)
                            Bitmap.createScaledBitmap(sw, clampedWidth, newH, true).also {
                                if (it !== sw) sw.recycle()
                            }
                        } else {
                            sw
                        }
                        val baos = ByteArrayOutputStream()
                        scaled.compress(Bitmap.CompressFormat.JPEG, clampedQuality, baos)
                        val outW = scaled.width
                        val outH = scaled.height
                        scaled.recycle()
                        val jpeg = baos.toByteArray()
                        if (jpeg.size > MAX_SCREENSHOT_BYTES) {
                            resultObj = JSONObject()
                                .put("ok", false)
                                .put("agent_error", "Screenshot exceeds 1.5 MB limit; reduce max_width or quality.")
                                .put("provenance", "measured")
                        } else {
                            resultObj = JSONObject()
                                .put("ok", true)
                                .put("mime_type", "image/jpeg")
                                .put("image_b64", Base64.getEncoder().encodeToString(jpeg))
                                .put("bytes", jpeg.size)
                                .put("width", outW)
                                .put("height", outH)
                                .put("backend", "android-accessibility-screenshot")
                                .put("provenance", "measured")
                        }
                    } catch (e: Exception) {
                        resultObj = JSONObject()
                            .put("ok", false)
                            .put("agent_error", "Screenshot encoding failed: ${e.message ?: "error"}")
                            .put("provenance", "measured")
                    } finally {
                        latch.countDown()
                    }
                }

                override fun onFailure(errorCode: Int) {
                    resultObj = JSONObject()
                        .put("ok", false)
                        .put("agent_error", "takeScreenshot failed with error code $errorCode")
                        .put("provenance", "measured")
                    latch.countDown()
                }
            },
        )

        latch.await(timeoutMs.coerceIn(500L, 10_000L), TimeUnit.MILLISECONDS)
        return resultObj
    }

    companion object {
        const val MAX_SCREENSHOT_BYTES = 1_572_864

        @Volatile var instance: RigmeshInputAccessibilityService? = null
        @Volatile var remoteControlAllowed: Boolean = false
        @Volatile var agentControlAllowed: Boolean = false
        @Volatile var uiTreeAllowed: Boolean = false
        @Volatile var screenshotAllowed: Boolean = false

        val isEnabled: Boolean
            get() = instance != null

        val isActiveForRemoteControl: Boolean
            get() = instance != null && (remoteControlAllowed || agentControlAllowed)
    }
}
