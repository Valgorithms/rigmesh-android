package org.valgorithms.rigmesh.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.view.accessibility.AccessibilityEvent
import org.valgorithms.rigmesh.peripherals.AndroidGlobalAction
import org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction

/**
 * Opt-in, privacy-preserving AccessibilityService (canRetrieveWindowContent="false") that
 * dispatches remote taps, swipes, scrolls, and Back/Home/Recents only while screen sharing is active.
 */
class RigmeshInputAccessibilityService : AccessibilityService() {

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Screen content reading is intentionally disabled.
    }

    override fun onInterrupt() {
        // No continuous state held.
    }

    override fun onDestroy() {
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    fun executeAction(action: TranslatedAndroidAction): Boolean {
        if (!remoteControlAllowed) {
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
                    dispatchGesture(gesture, null, null)
                }
            }
            is TranslatedAndroidAction.GlobalNav -> {
                val globalId = when (action.action) {
                    AndroidGlobalAction.BACK -> GLOBAL_ACTION_BACK
                    AndroidGlobalAction.HOME -> GLOBAL_ACTION_HOME
                    AndroidGlobalAction.RECENTS -> GLOBAL_ACTION_RECENTS
                }
                performGlobalAction(globalId)
            }
            TranslatedAndroidAction.ReleaseAll -> true
        }
    }

    companion object {
        @Volatile var instance: RigmeshInputAccessibilityService? = null
        @Volatile var remoteControlAllowed: Boolean = false

        val isEnabled: Boolean
            get() = instance != null

        val isActiveForRemoteControl: Boolean
            get() = instance != null && remoteControlAllowed
    }
}
