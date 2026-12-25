package org.valgorithms.rigmesh.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.hardware.AndroidTelemetryProvider
import org.valgorithms.rigmesh.hardware.SystemTelemetrySource
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidWorkerServer
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class RigmeshNodeService : Service() {
    private var workerServer: AndroidWorkerServer? = null
    private var updateScheduler: ScheduledExecutorService? = null
    private val updateInFlight = AtomicBoolean(false)
    @Volatile private var lastNotifiedTag: String? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopWorker()
            stopSelf()
            return START_NOT_STICKY
        }

        val store = PersistentNodeStore(filesDir)
        if (workerServer == null) {
            val identity = store.loadOrCreateIdentity()
            val trustStore = store.loadTrustStore()
            val server = AndroidWorkerServer(
                identity = identity,
                trustStore = trustStore,
                inventoryProvider = { AndroidHardwareDiscovery.discover(applicationContext) },
                policyProvider = {
                    MobileSharePolicy(
                        listenerEnabled = true,
                        allowOnBattery = true,
                        minBatteryPercent = 25,
                        wifiOnly = true,
                    )
                },
                snapshotProvider = { AndroidHardwareDiscovery.snapshotFromContext(applicationContext) },
                trustStoreProvider = { store.loadTrustStore() },
                updateTriggerHandler = { triggerBackgroundUpdateCheck(store, force = true) },
                telemetryProvider = AndroidTelemetryProvider(SystemTelemetrySource(applicationContext)),
                wifiProvider = { AndroidHardwareDiscovery.isUnmeteredWifi(applicationContext) },
            )
            if (trustStore.allPeers().isNotEmpty()) {
                try {
                    server.start(bindAddress = "0.0.0.0", port = 45120)
                } catch (_: Exception) {
                    server.start(bindAddress = "0.0.0.0", port = 0)
                }
            } else {
                server.start(bindAddress = "127.0.0.1", port = 0)
            }
            workerServer = server
        }

        if (updateScheduler == null) {
            val scheduler = Executors.newSingleThreadScheduledExecutor()
            scheduler.scheduleWithFixedDelay(
                { triggerBackgroundUpdateCheck(store, force = false) },
                2L,
                15L,
                TimeUnit.MINUTES,
            )
            updateScheduler = scheduler
        }
        return START_NOT_STICKY
    }

    private fun triggerBackgroundUpdateCheck(store: PersistentNodeStore, force: Boolean): JSONObject {
        if (!force && !store.loadAutoUpdateEnabled()) {
            return JSONObject().put("ok", true).put("action", "disabled")
        }
        if (!updateInFlight.compareAndSet(false, true)) {
            return JSONObject().put("ok", true).put("action", "check_in_progress")
        }
        val installed = try {
            packageManager.getPackageInfo(packageName, 0).versionName ?: "0.2.0"
        } catch (_: Exception) {
            "0.2.0"
        }
        val scheduler = updateScheduler
        if (force && scheduler != null && !scheduler.isShutdown) {
            scheduler.execute {
                try {
                    performBackgroundUpdate(store, installed)
                } finally {
                    updateInFlight.set(false)
                }
            }
            return JSONObject()
                .put("ok", true)
                .put("action", "update_check_started")
                .put("current_version", installed)
        }
        return try {
            performBackgroundUpdate(store, installed)
        } finally {
            updateInFlight.set(false)
        }
    }

    private fun performBackgroundUpdate(store: PersistentNodeStore, installedVersion: String): JSONObject {
        return try {
            val lastEtag = store.loadLastUpdateEtag()
            val check = GitHubApkUpdater.checkLatest(installedVersion, lastEtag = lastEtag)
            if (check.etag != null && check.etag != lastEtag) {
                store.saveLastUpdateEtag(check.etag)
            }
            val rel = GitHubApkUpdater.isInstallableSignedRelease(check)
            if (rel == null) {
                return JSONObject()
                    .put("ok", true)
                    .put("action", "up_to_date")
                    .put("status", if (check.notModified) "not_modified" else "up_to_date")
                    .put("current_version", installedVersion)
            }
            val outDir = File(cacheDir, "updates")
            val verified = GitHubApkUpdater.cachedVerifiedApk(outDir, rel)
                ?: GitHubApkUpdater.downloadAndVerifyApk(rel, outDir)
            GitHubApkUpdater.cleanupOldApks(outDir, verified.name)
            if (lastNotifiedTag != rel.tagName) {
                postUpdateReadyNotification(rel.tagName, verified)
                lastNotifiedTag = rel.tagName
            }
            JSONObject()
                .put("ok", true)
                .put("action", "downloaded_ready_to_install")
                .put("latest_version", rel.version)
                .put("tag_name", rel.tagName)
        } catch (e: Exception) {
            JSONObject()
                .put("ok", true)
                .put("action", "check_failed")
                .put("error", e.message ?: "offline")
        }
    }

    private fun postUpdateReadyNotification(tagName: String, verifiedApk: File) {
        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val channel = NotificationChannel(
                    UPDATE_CHANNEL_ID,
                    "Rigmesh Updates",
                    NotificationManager.IMPORTANCE_HIGH,
                )
                nm.createNotificationChannel(channel)
            }
            val installIntent = GitHubApkUpdater.createInstallIntent(this, verifiedApk)
            val pending = PendingIntent.getActivity(
                this,
                UPDATE_NOTIFICATION_ID,
                installIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val notification = NotificationCompat.Builder(this, UPDATE_CHANNEL_ID)
                .setContentTitle("Rigmesh $tagName Ready to Install")
                .setContentText("SHA-256 verified signed APK downloaded. Tap to update.")
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentIntent(pending)
                .setAutoCancel(true)
                .build()
            nm.notify(UPDATE_NOTIFICATION_ID, notification)
        } catch (_: Exception) {
        }
    }

    private fun stopWorker() {
        updateScheduler?.shutdownNow()
        updateScheduler = null
        workerServer?.stop()
        workerServer = null
    }

    override fun onDestroy() {
        stopWorker()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_START = "org.valgorithms.rigmesh.action.START_WORKER"
        const val ACTION_STOP = "org.valgorithms.rigmesh.action.STOP_WORKER"
        private const val UPDATE_CHANNEL_ID = "rigmesh_updates"
        private const val UPDATE_NOTIFICATION_ID = 45122
    }
}
