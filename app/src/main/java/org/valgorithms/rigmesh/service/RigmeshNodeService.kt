package org.valgorithms.rigmesh.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.WindowManager
import androidx.core.app.NotificationCompat
import org.json.JSONArray
import org.json.JSONObject
import org.valgorithms.rigmesh.agent.AgentAuditLogger
import org.valgorithms.rigmesh.agent.AndroidAgentControlHandler
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.hardware.AndroidTelemetryProvider
import org.valgorithms.rigmesh.hardware.SystemTelemetrySource
import org.valgorithms.rigmesh.peripherals.AndroidTouchGestureTranslator
import org.valgorithms.rigmesh.peripherals.ScreenPoint
import org.valgorithms.rigmesh.peripherals.TranslatedAndroidAction
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.AiAutonomyTier
import org.valgorithms.rigmesh.security.DiscoveryPolicy
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustedPeer
import org.valgorithms.rigmesh.ui.MainActivity
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidWorkerServer
import org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer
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
    val unattendedControlActive: Boolean = false,
    val discoveryPolicy: DiscoveryPolicy = DiscoveryPolicy.LAN_ALL,
    val aiAutonomyTier: AiAutonomyTier = AiAutonomyTier.OFF,
    val agentEmergencyStopped: Boolean = false,
    val keepScreenAwakePref: Boolean = false,
    val screenAwakeHeld: Boolean = false,
    val remoteKeepAwakeUntilUnix: Long = 0L,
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
    private val udpLock = Any()
    private val keepAwakeLock = Any()
    @Volatile private var workerServer: AndroidWorkerServer? = null
    private var agentControlHandler: AndroidAgentControlHandler? = null
    private var workerLanBound: Boolean = false
    @Volatile private var workerEnabled: Boolean = false
    @Volatile private var screenShareActive: Boolean = false
    private var unattendedUdpServer: AndroidUdpLoopbackServer? = null
    private var unattendedController: AndroidHostSessionController? = null
    private var nodePowerLocks: HostPowerLocks? = null
    private var keepAwakeScheduler: ScheduledExecutorService? = null
    private var keepAwakeExpiryFuture: ScheduledFuture<*>? = null
    private var keepAwakeLeaseGen: Long = 0L
    @Volatile private var serviceDestroyed: Boolean = false
    @Volatile private var shuttingDown: Boolean = false
    @Volatile private var unattendedControlActive: Boolean = false
    @Volatile private var discoveryPolicy: DiscoveryPolicy = DiscoveryPolicy.LAN_ALL
    @Volatile private var aiAutonomyTier: AiAutonomyTier = AiAutonomyTier.OFF
    @Volatile private var agentEmergencyStopped: Boolean = false
    @Volatile private var keepScreenAwakePref: Boolean = false
    @Volatile private var screenAwakeHeld: Boolean = false
    @Volatile private var remoteKeepAwakeUntilUnix: Long = 0L
    @Volatile private var lanResponder: LanPairingResponder? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var pairingExpiryScheduler: ScheduledExecutorService? = null
    private var pairingExpiryFuture: ScheduledFuture<*>? = null
    private var updateScheduler: ScheduledExecutorService? = null
    private val updateInFlight = AtomicBoolean(false)
    @Volatile private var lastNotifiedTag: String? = null

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val allowStart = synchronized(keepAwakeLock) {
            if (serviceDestroyed) {
                false
            } else {
                shuttingDown = false
                true
            }
        }
        if (!allowStart) {
            return START_NOT_STICKY
        }
        val store = PersistentNodeStore(filesDir)
        val initialPrefs = store.loadAppPrefs()
        discoveryPolicy = initialPrefs.discoveryPolicy
        aiAutonomyTier = initialPrefs.aiAutonomyTier
        agentEmergencyStopped = initialPrefs.agentEmergencyStopped
        keepScreenAwakePref = initialPrefs.keepScreenAwakeWhileHosting
        syncAgentAccessibilityFlags(initialPrefs)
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
                    syncKeepScreenAwake()
                    emitStatus("Worker listener stopped; active host services remain running.")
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
                if (active) {
                    releaseUnattendedUdpHostSync()
                    screenShareActive = true
                    isRunning = true
                    startHostForegroundNotification(buildNotificationText())
                    ensureDiscoveryResponder(store)
                    syncKeepScreenAwake()
                    emitStatus("Discoverable on LAN while phone screen sharing is active.")
                    updateHostNotification()
                } else {
                    screenShareActive = false
                    if (store.loadAppPrefs().unattendedRemoteControl) {
                        ensureUnattendedUdpHost(store)
                    }
                    if (!shouldKeepServiceAlive()) {
                        shutdownAll("Phone screen sharing and LAN discovery stopped.")
                        stopSelf()
                    } else {
                        syncKeepScreenAwake()
                        emitStatus("Phone screen sharing stopped.")
                        updateHostNotification()
                    }
                }
                return START_NOT_STICKY
            }

            ACTION_RESTORE_SAVED_STATE -> {
                val prefs = store.loadAppPrefs()
                discoveryPolicy = prefs.discoveryPolicy
                aiAutonomyTier = prefs.aiAutonomyTier
                agentEmergencyStopped = prefs.agentEmergencyStopped
                keepScreenAwakePref = prefs.keepScreenAwakeWhileHosting
                syncAgentAccessibilityFlags(prefs)
                var workerStartupError: String? = null
                if (prefs.rememberedWorkerEnabled || prefs.aiAutonomyTier != AiAutonomyTier.OFF) {
                    workerEnabled = prefs.rememberedWorkerEnabled
                    isWorkerEnabled = prefs.rememberedWorkerEnabled
                    try {
                        ensureWorkerServer(store)
                        ensureUpdateScheduler(store)
                    } catch (t: Throwable) {
                        workerStartupError = PrivacySanitizer.sanitizeString(t.message ?: "error")
                    }
                }
                if (prefs.unattendedRemoteControl && !screenShareActive) {
                    ensureUnattendedUdpHost(store)
                }
                if (shouldKeepServiceAlive()) {
                    isRunning = true
                    startHostForegroundNotification(buildNotificationText())
                    ensureDiscoveryResponder(store)
                    syncKeepScreenAwake()
                    val statusMsg = if (workerStartupError != null) {
                        "Restored host services with worker startup failure: $workerStartupError"
                    } else {
                        "Restored saved host services (policy=${discoveryPolicy.wireValue}, ai=${aiAutonomyTier.wireValue})."
                    }
                    emitStatus(statusMsg)
                    updateHostNotification()
                } else {
                    val shutdownMsg = if (workerStartupError != null) {
                        "Failed to restore worker listener: $workerStartupError"
                    } else {
                        "No saved host services enabled."
                    }
                    shutdownAll(shutdownMsg)
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_APPLY_PREFS -> {
                val prefs = store.loadAppPrefs()
                discoveryPolicy = prefs.discoveryPolicy
                aiAutonomyTier = prefs.aiAutonomyTier
                agentEmergencyStopped = prefs.agentEmergencyStopped
                keepScreenAwakePref = prefs.keepScreenAwakeWhileHosting
                syncAgentAccessibilityFlags(prefs)
                var workerStartupError: String? = null
                if (prefs.aiAutonomyTier != AiAutonomyTier.OFF) {
                    try {
                        ensureWorkerServer(store)
                    } catch (t: Throwable) {
                        workerStartupError = PrivacySanitizer.sanitizeString(t.message ?: "error")
                    }
                }
                if (prefs.unattendedRemoteControl && !screenShareActive) {
                    ensureUnattendedUdpHost(store)
                } else if (!prefs.unattendedRemoteControl) {
                    stopUnattendedUdpHost(clearRemoteControlFlag = true)
                }
                if (shouldKeepServiceAlive()) {
                    isRunning = true
                    startHostForegroundNotification(buildNotificationText())
                    ensureDiscoveryResponder(store)
                    syncKeepScreenAwake()
                    val statusMsg = if (workerStartupError != null) {
                        "Applied automation preferences with worker startup failure: $workerStartupError"
                    } else {
                        "Applied automation preferences (policy=${discoveryPolicy.wireValue}, ai=${aiAutonomyTier.wireValue})."
                    }
                    emitStatus(statusMsg)
                    updateHostNotification()
                } else {
                    val shutdownMsg = if (workerStartupError != null) {
                        "Worker startup failed while applying preferences: $workerStartupError"
                    } else {
                        "Automation preferences applied; host service idle."
                    }
                    shutdownAll(shutdownMsg)
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_TOGGLE_AGENT_ESTOP -> {
                val nextStopped = if (intent?.hasExtra(EXTRA_ENABLED) == true) {
                    intent.getBooleanExtra(EXTRA_ENABLED, true)
                } else {
                    !store.loadAppPrefs().agentEmergencyStopped
                }
                val updated = store.updateAppPrefs { it.copy(agentEmergencyStopped = nextStopped) }
                agentEmergencyStopped = updated.agentEmergencyStopped
                aiAutonomyTier = updated.aiAutonomyTier
                keepScreenAwakePref = updated.keepScreenAwakeWhileHosting
                syncAgentAccessibilityFlags(updated)
                if (shouldKeepServiceAlive()) {
                    isRunning = true
                    syncKeepScreenAwake()
                    emitStatus(if (nextStopped) "AI Emergency Stop ENABLED." else "AI Emergency Stop cleared.")
                    updateHostNotification()
                } else {
                    shutdownAll(if (nextStopped) "AI Emergency Stop ENABLED." else "Host service idle.")
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_SET_UNATTENDED_CONTROL -> {
                val enabled = intent?.getBooleanExtra(EXTRA_ENABLED, false) ?: false
                val updated = store.updateAppPrefs { it.copy(unattendedRemoteControl = enabled) }
                discoveryPolicy = updated.discoveryPolicy
                keepScreenAwakePref = updated.keepScreenAwakeWhileHosting
                if (enabled && !screenShareActive) {
                    ensureUnattendedUdpHost(store)
                } else if (!enabled) {
                    stopUnattendedUdpHost(clearRemoteControlFlag = true)
                }
                if (shouldKeepServiceAlive()) {
                    isRunning = true
                    startHostForegroundNotification(buildNotificationText())
                    ensureDiscoveryResponder(store)
                    syncKeepScreenAwake()
                    val msg = if (unattendedControlActive) {
                        "Unattended remote touch host active on UDP :${RigmeshHostStreamService.HOST_UDP_PORT}."
                    } else if (enabled) {
                        "Unattended control armed (pair a PC to bind UDP :${RigmeshHostStreamService.HOST_UDP_PORT})."
                    } else {
                        "Unattended remote touch host disabled."
                    }
                    emitStatus(msg)
                    updateHostNotification()
                } else {
                    shutdownAll("Unattended remote touch host disabled.")
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            else -> {
                // ACTION_START: enable worker TCP listener + LAN discovery responder.
                isRunning = true
                workerEnabled = true
                isWorkerEnabled = true
                startHostForegroundNotification(buildNotificationText())
                try {
                    ensureWorkerServer(store)
                    if (store.loadAppPrefs().unattendedRemoteControl && !screenShareActive) {
                        ensureUnattendedUdpHost(store)
                    }
                    ensureDiscoveryResponder(store)
                    ensureUpdateScheduler(store)
                    syncKeepScreenAwake()
                    val msg = if (workerLanBound) {
                        "Worker listener active on port ${workerServer?.boundPort ?: DEFAULT_SERVICE_PORT} (discoverable on UDP :${lanResponder?.boundPort ?: 0})."
                    } else {
                        "Worker listener active on loopback until paired (discoverable on UDP :${lanResponder?.boundPort ?: 0})."
                    }
                    emitStatus(msg)
                    updateHostNotification()
                } catch (t: Throwable) {
                    val err = PrivacySanitizer.sanitizeString(t.message ?: "error")
                    if (!hasActiveHostListeners()) {
                        shutdownAll("Failed to start host service: $err")
                        stopSelf()
                    } else {
                        syncKeepScreenAwake()
                        emitStatus("Host startup partial failure: $err")
                        updateHostNotification()
                    }
                }
                return START_NOT_STICKY
            }
        }
    }

    private fun remoteKeepAwakeRemainingSec(nowUnix: Long = System.currentTimeMillis() / 1000L): Long {
        val until = remoteKeepAwakeUntilUnix
        return if (until > nowUnix) until - nowUnix else 0L
    }

    private fun isAnyHostServiceActive(): Boolean =
        workerEnabled || screenShareActive || unattendedControlActive || aiAutonomyTier != AiAutonomyTier.OFF

    private fun shouldKeepServiceAlive(): Boolean {
        val pairingOpen = lanResponder?.isPairingOpen() == true
        return isAnyHostServiceActive() ||
            pairingOpen ||
            remoteKeepAwakeRemainingSec() > 0L
    }

    private fun hasActiveHostListeners(): Boolean = shouldHoldNetworkPowerLocks(
        workerServerRunning = workerServer != null,
        lanResponderRunning = lanResponder?.isRunning == true,
        unattendedUdpActive = unattendedControlActive,
    )

    private fun syncKeepScreenAwake() {
        synchronized(keepAwakeLock) {
            if (serviceDestroyed || shuttingDown || !isRunning) {
                keepAwakeExpiryFuture?.cancel(false)
                keepAwakeExpiryFuture = null
                remoteKeepAwakeUntilUnix = 0L
                try {
                    nodePowerLocks?.release()
                } catch (_: Throwable) {
                }
                powerLockState = PowerLockState()
                screenAwakeHeld = false
                return
            }
            if (agentEmergencyStopped) {
                keepAwakeLeaseGen++
                keepAwakeExpiryFuture?.cancel(false)
                keepAwakeExpiryFuture = null
                remoteKeepAwakeUntilUnix = 0L
            }
            val remaining = remoteKeepAwakeRemainingSec()
            if (remaining <= 0L) {
                keepAwakeExpiryFuture?.cancel(false)
                keepAwakeExpiryFuture = null
                remoteKeepAwakeUntilUnix = 0L
            }
            val holdScreen = KeepAwakeLeasePolicy.shouldHoldScreenAwake(
                prefEnabled = keepScreenAwakePref,
                remoteLeaseRemainingSeconds = remaining,
                emergencyStopped = agentEmergencyStopped,
                anyHostServiceActive = isAnyHostServiceActive(),
            )
            val holdNetwork = hasActiveHostListeners()
            if (holdNetwork || holdScreen) {
                val locks = try {
                    nodePowerLocks ?: HostPowerLocks.fromContext(
                        context = applicationContext,
                        tagPrefix = NODE_POWER_LOCK_TAG_PREFIX,
                        includeWifiLock = true,
                        includeScreenLock = true,
                    ).also { nodePowerLocks = it }
                } catch (_: Throwable) {
                    null
                }
                val st = syncNodePowerLocks(
                    locks = locks,
                    holdNetworkLocks = holdNetwork,
                    holdScreenAwake = holdScreen,
                )
                powerLockState = st
                screenAwakeHeld = st.screenLockHeld
            } else {
                try {
                    powerLockState = nodePowerLocks?.release() ?: PowerLockState()
                } catch (_: Throwable) {
                    powerLockState = PowerLockState()
                }
                screenAwakeHeld = false
            }
        }
    }

    private fun setRemoteKeepAwakeLease(enabled: Boolean, durationSeconds: Int): JSONObject {
        val clamped: Int
        val remaining: Long
        val held: Boolean
        synchronized(keepAwakeLock) {
            if (serviceDestroyed || !isRunning) {
                return JSONObject()
                    .put("ok", false)
                    .put("agent_error", "Host service is stopping.")
                    .put("provenance", "measured")
            }
            if (enabled && agentEmergencyStopped) {
                return JSONObject()
                    .put("ok", false)
                    .put("agent_error", "Emergency stop is active on this device.")
                    .put("provenance", "measured")
            }
            keepAwakeExpiryFuture?.cancel(false)
            keepAwakeExpiryFuture = null
            val leaseGen = ++keepAwakeLeaseGen
            if (!enabled) {
                remoteKeepAwakeUntilUnix = 0L
                clamped = 0
            } else {
                clamped = KeepAwakeLeasePolicy.clampLeaseSeconds(durationSeconds)
                val nowUnix = System.currentTimeMillis() / 1000L
                remoteKeepAwakeUntilUnix = nowUnix + clamped.toLong()
                val scheduler = keepAwakeScheduler ?: Executors.newSingleThreadScheduledExecutor { r ->
                    Thread(r, "rigmesh-keepawake-timer").apply { isDaemon = true }
                }.also {
                    keepAwakeScheduler = it
                }
                keepAwakeExpiryFuture = scheduler.schedule({
                    synchronized(keepAwakeLock) {
                        if (serviceDestroyed || !isRunning || keepAwakeLeaseGen != leaseGen) {
                            return@schedule
                        }
                        remoteKeepAwakeUntilUnix = 0L
                        keepAwakeExpiryFuture = null
                        syncKeepScreenAwake()
                    }
                    mainHandler.post {
                        if (serviceDestroyed || !isRunning) return@post
                        if (!shouldKeepServiceAlive()) {
                            shutdownAll("Remote keep-awake lease expired.")
                            stopSelf()
                        } else {
                            emitStatus("Remote keep-awake lease expired.")
                            updateHostNotification()
                        }
                    }
                }, clamped.toLong(), TimeUnit.SECONDS)
            }
            syncKeepScreenAwake()
            remaining = remoteKeepAwakeRemainingSec()
            held = screenAwakeHeld
        }
        mainHandler.post {
            if (serviceDestroyed || !isRunning) return@post
            emitStatus(
                if (enabled && remaining > 0L) {
                    "Remote screen keep-awake active (${remaining}s lease)."
                } else {
                    "Remote screen keep-awake released."
                },
            )
            updateHostNotification()
        }
        return JSONObject()
            .put("ok", true)
            .put("keep_awake_active", held)
            .put("pref_enabled", keepScreenAwakePref)
            .put("duration_seconds", clamped)
            .put("lease_remaining_sec", remaining)
            .put("provenance", "measured")
    }

    private fun releaseNodePowerLocks(clearInstance: Boolean = false) {
        synchronized(keepAwakeLock) {
            keepAwakeLeaseGen++
            keepAwakeExpiryFuture?.cancel(false)
            keepAwakeExpiryFuture = null
            keepAwakeScheduler?.shutdownNow()
            keepAwakeScheduler = null
            remoteKeepAwakeUntilUnix = 0L
            try {
                powerLockState = nodePowerLocks?.release() ?: PowerLockState()
            } catch (_: Throwable) {
                powerLockState = PowerLockState()
            }
            if (clearInstance) {
                nodePowerLocks = null
            }
            screenAwakeHeld = false
        }
    }

    private fun syncAgentAccessibilityFlags(prefs: org.valgorithms.rigmesh.security.AndroidAppPrefs) {
        val aiActive = prefs.aiAutonomyTier != AiAutonomyTier.OFF && !prefs.agentEmergencyStopped
        RigmeshInputAccessibilityService.agentControlAllowed = aiActive && prefs.aiAutonomyTier.rank >= AiAutonomyTier.OPERATOR.rank
        RigmeshInputAccessibilityService.screenshotAllowed = aiActive
        RigmeshInputAccessibilityService.uiTreeAllowed = aiActive && prefs.agentUiTreeEnabled
    }

    private fun ensureAgentControlHandler(store: PersistentNodeStore): AndroidAgentControlHandler {
        agentControlHandler?.let { return it }
        val identity = store.loadOrCreateIdentity()
        val audit = AgentAuditLogger(filesDir)
        val handler = AndroidAgentControlHandler(
            localPeerId = identity.peerId,
            baseDir = filesDir,
            nodeStore = store,
            auditLogger = audit,
            trustStoreProvider = { store.loadTrustStoreCached() },
            displaySizeProvider = { realDisplaySize() },
            screenshotProvider = { maxW, quality ->
                val svc = RigmeshInputAccessibilityService.instance
                svc?.takeAccessibilityScreenshot(maxW, quality)
                    ?: JSONObject()
                        .put("ok", false)
                        .put("agent_error", "Accessibility Service is not enabled on this phone.")
                        .put("provenance", "untested")
            },
            uiTreeProvider = { maxNodes, includeInvisible ->
                val svc = RigmeshInputAccessibilityService.instance
                svc?.captureUiTree(maxNodes, includeInvisible)
                    ?: JSONObject()
                        .put("ok", false)
                        .put("agent_error", "Accessibility Service is not enabled on this phone.")
                        .put("provenance", "untested")
            },
            uiActionProvider = { nodeId, action, text ->
                RigmeshInputAccessibilityService.instance?.performUiNodeAction(nodeId, action, text) ?: false
            },
            tapProvider = { px, py, isDouble ->
                val svc = RigmeshInputAccessibilityService.instance ?: return@AndroidAgentControlHandler false
                val ok = svc.executeAction(TranslatedAndroidAction.TouchStroke(listOf(ScreenPoint(px, py)), 65L))
                if (isDouble && ok) {
                    mainHandler.postDelayed({
                        svc.executeAction(TranslatedAndroidAction.TouchStroke(listOf(ScreenPoint(px, py)), 65L))
                    }, 110L)
                }
                ok
            },
            dragProvider = { x1, y1, x2, y2, durationMs ->
                RigmeshInputAccessibilityService.instance?.executeAction(
                    TranslatedAndroidAction.TouchStroke(listOf(ScreenPoint(x1, y1), ScreenPoint(x2, y2)), durationMs),
                ) ?: false
            },
            scrollProvider = { dx, dy ->
                val (dw, dh) = realDisplaySize()
                val cx = dw / 2f
                val cy = dh / 2f
                val tx = (cx - dx.toFloat().coerceIn(-dw * 0.4f, dw * 0.4f)).coerceIn(20f, dw - 20f)
                val ty = (cy + dy.toFloat().coerceIn(-dh * 0.4f, dh * 0.4f)).coerceIn(20f, dh - 20f)
                RigmeshInputAccessibilityService.instance?.executeAction(
                    TranslatedAndroidAction.TouchStroke(listOf(ScreenPoint(cx, cy), ScreenPoint(tx, ty)), 260L),
                ) ?: false
            },
            typeTextProvider = { text ->
                RigmeshInputAccessibilityService.instance?.typeTextIntoFocusedField(text) ?: false
            },
            navProvider = { action ->
                RigmeshInputAccessibilityService.instance?.performNavAction(action) ?: false
            },
            clipboardGetProvider = {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val clip = cm?.primaryClip
                if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(this)?.toString() else null
            },
            clipboardSetProvider = { text ->
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@AndroidAgentControlHandler false
                cm.setPrimaryClip(ClipData.newPlainText("rigmesh", text))
                true
            },
            listAppsProvider = {
                val arr = JSONArray()
                try {
                    val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                    val resolved = packageManager.queryIntentActivities(launchIntent, 0)
                    for (ri in resolved.take(200)) {
                        val pkg = ri.activityInfo?.packageName ?: continue
                        val label = ri.loadLabel(packageManager)?.toString() ?: pkg
                        arr.put(JSONObject().put("id", pkg).put("name", label))
                    }
                } catch (_: Exception) {
                }
                arr
            },
            launchAppProvider = { pkg ->
                try {
                    val intent = packageManager.getLaunchIntentForPackage(pkg) ?: return@AndroidAgentControlHandler false
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    startActivity(intent)
                    true
                } catch (_: Exception) {
                    false
                }
            },
            openUrlProvider = { url ->
                try {
                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    startActivity(intent)
                    true
                } catch (_: Exception) {
                    false
                }
            },
            accessibilityReadyProvider = { RigmeshInputAccessibilityService.isEnabled },
            onEmergencyStopChanged = { stopped ->
                agentEmergencyStopped = stopped
                syncAgentAccessibilityFlags(store.loadAppPrefs())
                syncKeepScreenAwake()
                mainHandler.post {
                    if (serviceDestroyed || !isRunning) return@post
                    emitStatus(if (stopped) "AI Emergency Stop ENABLED remotely." else "AI Emergency Stop cleared remotely.")
                    updateHostNotification()
                }
            },
            keepAwakeStatusProvider = {
                JSONObject()
                    .put("active", screenAwakeHeld || RigmeshHostStreamService.powerLockState.screenLockHeld)
                    .put("pref_enabled", keepScreenAwakePref)
                    .put("lease_remaining_sec", remoteKeepAwakeRemainingSec())
            },
            keepAwakeControlProvider = { enabled, durationSec ->
                setRemoteKeepAwakeLease(enabled, durationSec)
            },
        )
        agentControlHandler = handler
        return handler
    }

    private fun currentServicePort(): Int {
        if (screenShareActive || unattendedControlActive) return RigmeshHostStreamService.HOST_UDP_PORT
        val bound = workerServer?.boundPort ?: 0
        return if (workerLanBound && bound in 1..65535) bound else DEFAULT_SERVICE_PORT
    }

    private fun ensureWorkerServer(store: PersistentNodeStore) {
        if (workerServer != null || synchronized(keepAwakeLock) { serviceDestroyed || shuttingDown }) return
        val identity = store.loadOrCreateIdentity()
        val trustStore = synchronized(trustLock) { store.loadTrustStore() }
        val agentHandler = ensureAgentControlHandler(store)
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
            agentFrameHandler = { frame, peerId -> agentHandler.handleFrame(frame, peerId) },
        )
        val lanBound = if (trustStore.allPeers().any { !it.revoked }) {
            try {
                server.start(bindAddress = "0.0.0.0", port = DEFAULT_SERVICE_PORT)
                true
            } catch (_: Exception) {
                server.start(bindAddress = "0.0.0.0", port = 0)
                true
            }
        } else {
            server.start(bindAddress = "127.0.0.1", port = 0)
            false
        }
        val rejected = synchronized(keepAwakeLock) {
            if (serviceDestroyed || shuttingDown) {
                true
            } else {
                workerLanBound = lanBound
                workerServer = server
                false
            }
        }
        if (rejected) {
            try {
                server.stop()
            } catch (_: Exception) {
            }
            return
        }
        syncKeepScreenAwake()
    }

    private fun restartWorkerOnLanIfNeeded(store: PersistentNodeStore) {
        if (!workerEnabled || workerLanBound || synchronized(keepAwakeLock) { serviceDestroyed || shuttingDown }) return
        try {
            workerServer?.stop()
        } catch (_: Exception) {
        }
        workerServer = null
        workerLanBound = false
        if (synchronized(keepAwakeLock) { serviceDestroyed || shuttingDown }) return
        try {
            ensureWorkerServer(store)
        } catch (_: Exception) {
        }
    }

    private fun realDisplaySize(): Pair<Int, Int> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val wm = getSystemService(Context.WINDOW_SERVICE) as WindowManager
            val bounds = wm.maximumWindowMetrics.bounds
            bounds.width() to bounds.height()
        } else {
            val dm = resources.displayMetrics
            dm.widthPixels to dm.heightPixels
        }
    }

    private fun ensureUnattendedUdpHost(store: PersistentNodeStore) {
        synchronized(udpLock) {
            if (screenShareActive) return
            if (!store.loadAppPrefs().unattendedRemoteControl) return
            val trustStore = synchronized(trustLock) { store.loadTrustStore() }
            if (trustStore.allPeers().none { !it.revoked }) return
            if (unattendedUdpServer != null) {
                unattendedControlActive = true
                RigmeshInputAccessibilityService.remoteControlAllowed = true
                return
            }
            val identity = store.loadOrCreateIdentity()
            val agentHandler = ensureAgentControlHandler(store)
            val translator = AndroidTouchGestureTranslator(
                screenWidthProvider = { realDisplaySize().first },
                screenHeightProvider = { realDisplaySize().second },
            )
            val controller = AndroidHostSessionController(
                localPeerId = identity.peerId,
                trustStoreProvider = { store.loadTrustStoreCached() },
                videoWidthProvider = { 160 },
                videoHeightProvider = { 160 },
                isInputLiveProvider = { RigmeshInputAccessibilityService.isActiveForRemoteControl },
                gestureTranslator = translator,
                onAction = { action ->
                    mainHandler.post {
                        RigmeshInputAccessibilityService.instance?.executeAction(action)
                    }
                },
                onRequestKeyFrame = {},
                agentFrameHandler = { frame, peerId -> agentHandler.handleFrame(frame, peerId) },
            )
            val server = AndroidUdpLoopbackServer(
                identity = identity,
                trustStore = trustStore,
                handler = { frame, peerId -> controller.handleFrame(frame, peerId) },
                datagramHandler = { bytes, peerId -> controller.handleDatagram(bytes, peerId) },
                enableStunResponder = true,
                trustStoreProvider = { store.loadTrustStoreCached() },
            )
            try {
                server.start(bindAddress = "0.0.0.0", port = RigmeshHostStreamService.HOST_UDP_PORT)
                val rejected = synchronized(keepAwakeLock) {
                    if (serviceDestroyed || shuttingDown) {
                        true
                    } else {
                        unattendedController = controller
                        unattendedUdpServer = server
                        unattendedControlActive = true
                        RigmeshInputAccessibilityService.remoteControlAllowed = true
                        false
                    }
                }
                if (rejected) {
                    try {
                        controller.clearAll()
                    } catch (_: Exception) {
                    }
                    try {
                        server.close()
                    } catch (_: Exception) {
                    }
                    return
                }
            } catch (e: Exception) {
                try {
                    server.close()
                } catch (_: Exception) {
                }
                unattendedController = null
                unattendedUdpServer = null
                unattendedControlActive = false
                emitStatus("Unattended UDP host bind failed: ${PrivacySanitizer.sanitizeString(e.message ?: "error")}")
            }
        }
        syncKeepScreenAwake()
    }

    private fun stopUnattendedUdpHost(clearRemoteControlFlag: Boolean) {
        synchronized(udpLock) {
            try {
                unattendedController?.clearAll()
            } catch (_: Exception) {
            }
            unattendedController = null
            try {
                unattendedUdpServer?.close()
            } catch (_: Exception) {
            }
            unattendedUdpServer = null
            unattendedControlActive = false
            if (clearRemoteControlFlag && !RigmeshHostStreamService.isSharing) {
                RigmeshInputAccessibilityService.remoteControlAllowed = false
            }
        }
        syncKeepScreenAwake()
    }

    private fun releaseUnattendedUdpHostSync() {
        stopUnattendedUdpHost(clearRemoteControlFlag = false)
    }

    private fun ensureDiscoveryResponder(store: PersistentNodeStore): LanPairingResponder? {
        val existing = lanResponder
        if (existing != null && existing.isRunning) {
            acquireMulticastLock()
            syncKeepScreenAwake()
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
            discoveryPolicyProvider = { store.loadAppPrefs().discoveryPolicy },
        )
        acquireMulticastLock()
        return try {
            try {
                responder.start(bindAddress = "0.0.0.0", port = LanPairingCrypto.DEFAULT_DISCOVERY_PORT)
            } catch (_: Exception) {
                responder.start(bindAddress = "0.0.0.0", port = 0)
            }
            val rejected = synchronized(keepAwakeLock) {
                if (serviceDestroyed || shuttingDown) {
                    true
                } else {
                    lanResponder = responder
                    false
                }
            }
            if (rejected) {
                try {
                    responder.close()
                } catch (_: Exception) {
                }
                releaseMulticastLock()
                return null
            }
            syncKeepScreenAwake()
            responder
        } catch (e: Exception) {
            try {
                responder.close()
            } catch (_: Exception) {
            }
            releaseMulticastLock()
            syncKeepScreenAwake()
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
        if (synchronized(keepAwakeLock) { serviceDestroyed || shuttingDown }) {
            return
        }
        restartWorkerOnLanIfNeeded(store)
        if (!synchronized(keepAwakeLock) { serviceDestroyed || shuttingDown } &&
            store.loadAppPrefs().unattendedRemoteControl && !screenShareActive
        ) {
            ensureUnattendedUdpHost(store)
        }
        syncKeepScreenAwake()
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
                if (!workerEnabled && !screenShareActive && !unattendedControlActive) {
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
            unattendedControlActive && workerEnabled ->
                "Worker & unattended touch host active (UDP :${RigmeshHostStreamService.HOST_UDP_PORT})"
            unattendedControlActive ->
                "Unattended remote touch host active (UDP :${RigmeshHostStreamService.HOST_UDP_PORT})"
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
        if (aiAutonomyTier != AiAutonomyTier.OFF) {
            val estopIntent = PendingIntent.getService(
                this,
                3,
                Intent(this, RigmeshNodeService::class.java).apply {
                    action = ACTION_TOGGLE_AGENT_ESTOP
                    putExtra(EXTRA_ENABLED, !agentEmergencyStopped)
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val estopLabel = if (agentEmergencyStopped) "Resume AI" else "Pause AI (E-Stop)"
            builder.addAction(android.R.drawable.ic_media_pause, estopLabel, estopIntent)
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
            unattendedControlActive = unattendedControlActive,
            discoveryPolicy = discoveryPolicy,
            aiAutonomyTier = aiAutonomyTier,
            agentEmergencyStopped = agentEmergencyStopped,
            keepScreenAwakePref = keepScreenAwakePref,
            screenAwakeHeld = screenAwakeHeld,
            remoteKeepAwakeUntilUnix = remoteKeepAwakeUntilUnix,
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
        syncKeepScreenAwake()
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
        syncKeepScreenAwake()
    }

    private fun shutdownAll(message: String) {
        synchronized(keepAwakeLock) {
            shuttingDown = true
        }
        try {
            workerEnabled = false
            screenShareActive = false
            isWorkerEnabled = false
            isRunning = false
            stopUnattendedUdpHost(clearRemoteControlFlag = true)
            stopWorker()
            stopDiscoveryResponder()
        } finally {
            releaseNodePowerLocks()
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        emitStatus(message)
    }

    override fun onDestroy() {
        synchronized(keepAwakeLock) {
            serviceDestroyed = true
            shuttingDown = true
        }
        try {
            if (activeInstance === this) {
                activeInstance = null
            }
            shutdownAll("Host service stopped.")
        } finally {
            releaseNodePowerLocks(clearInstance = true)
            super.onDestroy()
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_START = "org.valgorithms.rigmesh.action.START_WORKER"
        const val ACTION_STOP = "org.valgorithms.rigmesh.action.STOP_WORKER"
        const val ACTION_OPEN_PAIRING = "org.valgorithms.rigmesh.action.OPEN_PAIRING"
        const val ACTION_CLOSE_PAIRING = "org.valgorithms.rigmesh.action.CLOSE_PAIRING"
        const val ACTION_SET_SCREEN_HOST = "org.valgorithms.rigmesh.action.SET_SCREEN_HOST"
        const val ACTION_RESTORE_SAVED_STATE = "org.valgorithms.rigmesh.action.RESTORE_SAVED_STATE"
        const val ACTION_APPLY_PREFS = "org.valgorithms.rigmesh.action.APPLY_PREFS"
        const val ACTION_SET_UNATTENDED_CONTROL = "org.valgorithms.rigmesh.action.SET_UNATTENDED_CONTROL"
        const val ACTION_TOGGLE_AGENT_ESTOP = "org.valgorithms.rigmesh.action.TOGGLE_AGENT_ESTOP"
        const val EXTRA_TTL_SECONDS = "ttl_seconds"
        const val EXTRA_SCREEN_SHARE_ACTIVE = "screen_share_active"
        const val EXTRA_ENABLED = "enabled"
        const val DEFAULT_SERVICE_PORT = 45120
        const val NODE_POWER_LOCK_TAG_PREFIX = "rigmesh:node-host"
        private const val HOST_CHANNEL_ID = "rigmesh_host_discovery"
        private const val HOST_NOTIFICATION_ID = 45123
        private const val UPDATE_CHANNEL_ID = "rigmesh_updates"
        private const val UPDATE_NOTIFICATION_ID = 45122

        @Volatile private var activeInstance: RigmeshNodeService? = null
        @Volatile var isRunning: Boolean = false
        @Volatile var isWorkerEnabled: Boolean = false
        @Volatile var powerLockState: PowerLockState = PowerLockState()
        @Volatile var currentStatus: HostNodeStatus = HostNodeStatus()
        @Volatile var stateListener: ((HostNodeStatus) -> Unit)? = null
        @Volatile var onPeerPairedListener: ((String, String?) -> Unit)? = null

        internal fun shouldHoldNetworkPowerLocks(
            workerServerRunning: Boolean,
            lanResponderRunning: Boolean,
            unattendedUdpActive: Boolean,
        ): Boolean = workerServerRunning || lanResponderRunning || unattendedUdpActive

        internal fun syncNodePowerLocks(
            locks: HostPowerLocks?,
            holdNetworkLocks: Boolean,
            holdScreenAwake: Boolean,
        ): PowerLockState {
            if (locks == null) return PowerLockState()
            return try {
                when {
                    holdNetworkLocks -> locks.acquire(keepScreenAwake = holdScreenAwake)
                    holdScreenAwake -> locks.acquireScreenAndCpu()
                    else -> locks.release()
                }
            } catch (_: Throwable) {
                PowerLockState()
            }
        }

        @Synchronized
        fun releaseUnattendedUdpHostForScreenShare() {
            activeInstance?.releaseUnattendedUdpHostSync()
        }
    }
}
