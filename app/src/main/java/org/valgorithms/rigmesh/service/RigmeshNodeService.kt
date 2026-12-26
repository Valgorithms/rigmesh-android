package org.valgorithms.rigmesh.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.hardware.AndroidTelemetryProvider
import org.valgorithms.rigmesh.hardware.SystemTelemetrySource
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.ui.MainActivity
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidWorkerServer
import org.valgorithms.rigmesh.wan.LanPairingCrypto
import org.valgorithms.rigmesh.wan.LanPairingResponder
import org.valgorithms.rigmesh.wan.LanPairingWindowStatus
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class HostNodeStatus(
    val workerEnabled: Boolean = false,
    val workerPort: Int = 0,
    val workerLanBound: Boolean = false,
    val discoveryPort: Int = 0,
    val screenShareActive: Boolean = false,
    val pairing: LanPairingWindowStatus = LanPairingWindowStatus(
        open = false,
        formattedPin = null,
        remainingSeconds = 0,
        attemptsLeft = 0,
        expiresAtUnix = 0L,
    ),
    val statusMessage: String = "",
)

class RigmeshNodeService : Service() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val trustLock = Any()
    private var workerServer: AndroidWorkerServer? = null
    private var workerLanBound: Boolean = false
    private var workerEnabled: Boolean = false
    private var screenShareActive: Boolean = false
    private var lanResponder: LanPairingResponder? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var pairingExpiryScheduler: ScheduledExecutorService? = null
    private var pairingExpiryFuture: ScheduledFuture<*>? = null
    private var updateScheduler: ScheduledExecutorService? = null
    private val updateInFlight = AtomicBoolean(false)
    @Volatile private var lastNotifiedTag: String? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val store = PersistentNodeStore(filesDir)
        val action = intent?.action ?: ACTION_START

        when (action) {
            ACTION_STOP -> {
                workerEnabled = false
                isWorkerEnabled = false
                stopWorker()
                if (!shouldKeepServiceAlive()) {
                    shutdownAll("Worker listener stopped.")
                    stopSelf()
                } else {
                    emitStatus("Worker listener stopped; LAN discovery remains active.")
                    updateHostNotification()
                }
                return START_NOT_STICKY
            }

            ACTION_OPEN_PAIRING -> {
                val ttlSeconds = intent?.getLongExtra(EXTRA_TTL_SECONDS, LanPairingCrypto.DEFAULT_WINDOW_SECONDS)
                    ?: LanPairingCrypto.DEFAULT_WINDOW_SECONDS
                isRunning = true
                startHostForegroundNotification(buildNotificationText())
                val responder = ensureDiscoveryResponder(store)
                if (responder == null) {
                    emitStatus("LAN discovery unavailable on UDP :${LanPairingCrypto.DEFAULT_DISCOVERY_PORT}.")
                    if (!shouldKeepServiceAlive()) {
                        shutdownAll("LAN discovery unavailable.")
                        stopSelf()
                    }
                    return START_NOT_STICKY
                }
                val window = responder.openPairingWindow(ttlSeconds = ttlSeconds)
                startPairingExpiryMonitor(store)
                emitStatus("Pairing PIN open (${window.formattedPin}) on UDP :${responder.boundPort}.")
                updateHostNotification()
                return START_NOT_STICKY
            }

            ACTION_CLOSE_PAIRING -> {
                lanResponder?.closePairingWindow()
                stopPairingExpiryMonitor()
                if (!shouldKeepServiceAlive()) {
                    shutdownAll("Pairing window closed.")
                    stopSelf()
                } else {
                    emitStatus("Pairing window closed.")
                    updateHostNotification()
                }
                return START_NOT_STICKY
            }

            ACTION_SET_SCREEN_HOST -> {
                val active = intent?.getBooleanExtra(EXTRA_SCREEN_SHARE_ACTIVE, false) ?: false
                screenShareActive = active
                if (active) {
                    isRunning = true
                    startHostForegroundNotification(buildNotificationText())
                    ensureDiscoveryResponder(store)
                    emitStatus("Discoverable on LAN while phone screen sharing is active.")
                    updateHostNotification()
                } else if (!shouldKeepServiceAlive()) {
                    shutdownAll("Phone screen sharing and LAN discovery stopped.")
                    stopSelf()
                } else {
                    emitStatus("Phone screen sharing stopped.")
                    updateHostNotification()
                }
                return START_NOT_STICKY
            }

            else -> {
                // ACTION_START: enable worker TCP listener + LAN discovery responder.
                isRunning = true
                workerEnabled = true
                isWorkerEnabled = true
                startHostForegroundNotification(buildNotificationText())
                ensureWorkerServer(store)
                ensureDiscoveryResponder(store)
                ensureUpdateScheduler(store)
                val msg = if (workerLanBound) {
                    "Worker listener active on port ${workerServer?.boundPort ?: DEFAULT_SERVICE_PORT} (discoverable on UDP :${lanResponder?.boundPort ?: 0})."
                } else {
                    "Worker listener active on loopback until paired (discoverable on UDP :${lanResponder?.boundPort ?: 0})."
                }
                emitStatus(msg)
                updateHostNotification()
                return START_NOT_STICKY
            }
        }
    }

    private fun shouldKeepServiceAlive(): Boolean {
        val pairingOpen = lanResponder?.isPairingOpen() == true
        return workerEnabled || screenShareActive || pairingOpen
    }

    private fun currentServicePort(): Int {
        if (screenShareActive) return RigmeshHostStreamService.HOST_UDP_PORT
        val bound = workerServer?.boundPort ?: 0
        return if (workerLanBound && bound in 1..65535) bound else DEFAULT_SERVICE_PORT
    }

    private fun ensureWorkerServer(store: PersistentNodeStore) {
        if (workerServer != null) return
        val identity = store.loadOrCreateIdentity()
        val trustStore = synchronized(trustLock) { store.loadTrustStore() }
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
            trustStoreProvider = { synchronized(trustLock) { store.loadTrustStore() } },
            updateTriggerHandler = { triggerBackgroundUpdateCheck(store, force = true) },
            telemetryProvider = AndroidTelemetryProvider(SystemTelemetrySource(applicationContext)),
            wifiProvider = { AndroidHardwareDiscovery.isUnmeteredWifi(applicationContext) },
        )
        if (trustStore.allPeers().any { !it.revoked }) {
            try {
                server.start(bindAddress = "0.0.0.0", port = DEFAULT_SERVICE_PORT)
                workerLanBound = true
            } catch (_: Exception) {
                server.start(bindAddress = "0.0.0.0", port = 0)
                workerLanBound = true
            }
        } else {
            server.start(bindAddress = "127.0.0.1", port = 0)
            workerLanBound = false
        }
        workerServer = server
    }

    private fun restartWorkerOnLanIfNeeded(store: PersistentNodeStore) {
        if (!workerEnabled || workerLanBound) return
        try {
            workerServer?.stop()
        } catch (_: Exception) {
        }
        workerServer = null
        workerLanBound = false
        try {
            ensureWorkerServer(store)
        } catch (_: Exception) {
        }
    }

    private fun ensureDiscoveryResponder(store: PersistentNodeStore): LanPairingResponder? {
        val existing = lanResponder
        if (existing != null && existing.isRunning) {
            acquireMulticastLock()
            return existing
        }
        val identity = store.loadOrCreateIdentity()
        val responder = LanPairingResponder(
            identity = identity,
            trustStoreProvider = { synchronized(trustLock) { store.loadTrustStore() } },
            label = "android-phone",
            osEnv = "android",
            servicePortProvider = { currentServicePort() },
            offeredScopes = LanPairingCrypto.DEFAULT_HOST_SCOPES,
            onPeerPaired = { peer, endpoint -> handlePeerPaired(store, peer, endpoint) },
            onWindowChanged = { window -> handlePairingWindowChanged(window) },
        )
        acquireMulticastLock()
        return try {
            try {
                responder.start(bindAddress = "0.0.0.0", port = LanPairingCrypto.DEFAULT_DISCOVERY_PORT)
            } catch (_: Exception) {
                responder.start(bindAddress = "0.0.0.0", port = 0)
            }
            lanResponder = responder
            responder
        } catch (e: Exception) {
            try {
                responder.close()
            } catch (_: Exception) {
            }
            releaseMulticastLock()
            emitStatus("LAN discovery error: ${PrivacySanitizer.sanitizeString(e.message ?: "bind failed")}")
            null
        }
    }

    private fun handlePeerPaired(store: PersistentNodeStore, peer: TrustedPeer, endpoint: String?) {
        synchronized(trustLock) {
            val trust = store.loadTrustStore()
            trust.trust(peer)
            store.saveTrustStore(trust)
            if (!endpoint.isNullOrBlank()) {
                store.savePeerEndpoint(peer.peerId, endpoint)
            }
        }
        restartWorkerOnLanIfNeeded(store)
        emitStatus("Paired with ${peer.label} via LAN PIN.")
        updateHostNotification()
        mainHandler.post {
            onPeerPairedListener?.invoke(peer.label, endpoint)
        }
    }

    private fun handlePairingWindowChanged(window: LanPairingWindowStatus) {
        if (!window.open) {
            stopPairingExpiryMonitor()
            if (!shouldKeepServiceAlive()) {
                mainHandler.post {
                    if (!shouldKeepServiceAlive()) {
                        shutdownAll("Pairing window closed.")
                        stopSelf()
                    }
                }
                return
            }
        }
        emitStatus(
            if (window.open) {
                "Pairing PIN open (${window.formattedPin}) on UDP :${lanResponder?.boundPort ?: 0}."
            } else {
                "Pairing window closed."
            }
        )
        updateHostNotification()
    }

    private fun startPairingExpiryMonitor(store: PersistentNodeStore) {
        if (pairingExpiryFuture != null) return
        val scheduler = pairingExpiryScheduler ?: Executors.newSingleThreadScheduledExecutor().also {
            pairingExpiryScheduler = it
        }
        pairingExpiryFuture = scheduler.scheduleWithFixedDelay({
            val responder = lanResponder ?: return@scheduleWithFixedDelay
            val status = responder.activePairingStatus()
            if (status.open) {
                emitStatus("Pairing PIN open (${status.formattedPin}) on UDP :${responder.boundPort}.")
            } else {
                stopPairingExpiryMonitor()
                if (!workerEnabled && !screenShareActive) {
                    mainHandler.post {
                        if (!shouldKeepServiceAlive()) {
                            shutdownAll("Pairing window expired.")
                            stopSelf()
                        }
                    }
                } else {
                    emitStatus("Pairing window expired.")
                    updateHostNotification()
                }
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    private fun stopPairingExpiryMonitor() {
        pairingExpiryFuture?.cancel(false)
        pairingExpiryFuture = null
    }

    private fun acquireMulticastLock() {
        try {
            val lock = multicastLock ?: run {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
                wm.createMulticastLock("rigmesh-lan-discovery").apply {
                    setReferenceCounted(false)
                    multicastLock = this
                }
            }
            if (!lock.isHeld) {
                lock.acquire()
            }
        } catch (_: Exception) {
        }
    }

    private fun releaseMulticastLock() {
        try {
            val lock = multicastLock
            if (lock != null && lock.isHeld) {
                lock.release()
            }
        } catch (_: Exception) {
        }
    }

    private fun ensureUpdateScheduler(store: PersistentNodeStore) {
        if (updateScheduler != null) return
        val scheduler = Executors.newSingleThreadScheduledExecutor()
        scheduler.scheduleWithFixedDelay(
            { triggerBackgroundUpdateCheck(store, force = false) },
            2L,
            15L,
            TimeUnit.MINUTES,
        )
        updateScheduler = scheduler
    }

    private fun buildNotificationText(): String {
        val window = lanResponder?.activePairingStatus()
        val discPort = lanResponder?.boundPort ?: 0
        return when {
            window != null && window.open ->
                "Pairing PIN: ${window.formattedPin} • Discoverable on UDP :$discPort"
            workerEnabled && screenShareActive ->
                "Worker TCP :${workerServer?.boundPort ?: 0} & screen share active • UDP :$discPort"
            workerEnabled ->
                "Worker listener active • Discoverable on UDP :$discPort"
            screenShareActive ->
                "Discoverable on LAN (UDP :$discPort) while sharing screen"
            else ->
                "LAN discovery active on UDP :$discPort"
        }
    }

    private fun buildHostNotification(contentText: String): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                HOST_CHANNEL_ID,
                "Rigmesh Host & LAN Discovery",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(channel)
        }
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = NotificationCompat.Builder(this, HOST_CHANNEL_ID)
            .setContentTitle("Rigmesh Android Node")
            .setContentText(contentText)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
        if (lanResponder?.isPairingOpen() == true) {
            val closeIntent = PendingIntent.getService(
                this,
                2,
                Intent(this, RigmeshNodeService::class.java).apply { action = ACTION_CLOSE_PAIRING },
                PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(android.R.drawable.ic_menu_close_clear_cancel, "Close PIN", closeIntent)
        }
        return builder.build()
    }

    private fun startHostForegroundNotification(contentText: String) {
        try {
            val notification = buildHostNotification(contentText)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(HOST_NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            } else {
                startForeground(HOST_NOTIFICATION_ID, notification)
            }
        } catch (_: Exception) {
        }
    }

    private fun updateHostNotification() {
        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(HOST_NOTIFICATION_ID, buildHostNotification(buildNotificationText()))
        } catch (_: Exception) {
        }
    }

    private fun emitStatus(message: String) {
        val status = HostNodeStatus(
            workerEnabled = workerEnabled,
            workerPort = workerServer?.boundPort ?: 0,
            workerLanBound = workerLanBound,
            discoveryPort = lanResponder?.boundPort ?: 0,
            screenShareActive = screenShareActive,
            pairing = lanResponder?.activePairingStatus() ?: LanPairingWindowStatus(false, null, 0, 0, 0L),
            statusMessage = message,
        )
        currentStatus = status
        mainHandler.post {
            stateListener?.invoke(status)
        }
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
        try {
            workerServer?.stop()
        } catch (_: Exception) {
        }
        workerServer = null
        workerLanBound = false
    }

    private fun stopDiscoveryResponder() {
        stopPairingExpiryMonitor()
        pairingExpiryScheduler?.shutdownNow()
        pairingExpiryScheduler = null
        try {
            lanResponder?.close()
        } catch (_: Exception) {
        }
        lanResponder = null
        releaseMulticastLock()
    }

    private fun shutdownAll(message: String) {
        workerEnabled = false
        screenShareActive = false
        isWorkerEnabled = false
        isRunning = false
        stopWorker()
        stopDiscoveryResponder()
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        emitStatus(message)
    }

    override fun onDestroy() {
        shutdownAll("Host service stopped.")
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_START = "org.valgorithms.rigmesh.action.START_WORKER"
        const val ACTION_STOP = "org.valgorithms.rigmesh.action.STOP_WORKER"
        const val ACTION_OPEN_PAIRING = "org.valgorithms.rigmesh.action.OPEN_PAIRING"
        const val ACTION_CLOSE_PAIRING = "org.valgorithms.rigmesh.action.CLOSE_PAIRING"
        const val ACTION_SET_SCREEN_HOST = "org.valgorithms.rigmesh.action.SET_SCREEN_HOST"
        const val EXTRA_TTL_SECONDS = "ttl_seconds"
        const val EXTRA_SCREEN_SHARE_ACTIVE = "screen_share_active"
        const val DEFAULT_SERVICE_PORT = 45120
        private const val HOST_CHANNEL_ID = "rigmesh_host_discovery"
        private const val HOST_NOTIFICATION_ID = 45123
        private const val UPDATE_CHANNEL_ID = "rigmesh_updates"
        private const val UPDATE_NOTIFICATION_ID = 45122

        @Volatile var isRunning: Boolean = false
        @Volatile var isWorkerEnabled: Boolean = false
        @Volatile var currentStatus: HostNodeStatus = HostNodeStatus()
        @Volatile var stateListener: ((HostNodeStatus) -> Unit)? = null
        @Volatile var onPeerPairedListener: ((String, String?) -> Unit)? = null
    }
}
