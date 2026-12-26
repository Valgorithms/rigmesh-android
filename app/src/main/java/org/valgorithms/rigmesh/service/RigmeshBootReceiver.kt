package org.valgorithms.rigmesh.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import org.valgorithms.rigmesh.security.AiAutonomyTier
import org.valgorithms.rigmesh.security.PersistentNodeStore

/**
 * Restores persisted host/unattended-control services on device boot or app update when opted in.
 */
class RigmeshBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = try {
            PersistentNodeStore(context.filesDir).loadAppPrefs()
        } catch (_: Throwable) {
            return
        }
        if (
            !prefs.startHostOnBoot ||
            (!prefs.rememberedWorkerEnabled && !prefs.unattendedRemoteControl && prefs.aiAutonomyTier == AiAutonomyTier.OFF)
        ) {
            return
        }
        try {
            ContextCompat.startForegroundService(
                context,
                Intent(context, RigmeshNodeService::class.java).apply {
                    this.action = RigmeshNodeService.ACTION_RESTORE_SAVED_STATE
                },
            )
        } catch (_: Throwable) {
            // Android 14+ background foreground-service restrictions may block startup in some contexts.
        }
    }
}
