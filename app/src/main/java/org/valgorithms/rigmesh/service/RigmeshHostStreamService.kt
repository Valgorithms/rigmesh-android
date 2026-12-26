package org.valgorithms.rigmesh.service

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.WindowManager
import androidx.core.app.NotificationCompat
import androidx.core.content.IntentCompat
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.hardware.HardwareSnapshot
import org.valgorithms.rigmesh.peripherals.AndroidTouchGestureTranslator
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.policy.PolicyVerdict
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.stream.AndroidScreenEncoder
import org.valgorithms.rigmesh.stream.ScreenCaptureGeometry
import org.valgorithms.rigmesh.ui.MainActivity
import org.valgorithms.rigmesh.wan.AndroidUdpLoopbackServer

/**
 * Foreground MediaProjection service streaming the Android screen over encrypted UDP 45120
 * (RMMS H.264) and dispatching authorized RMHI remote touch events via AccessibilityService.
 */
class RigmeshHostStreamService : Service() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var mediaProjection: MediaProjection? = null
    private var screenEncoder: AndroidScreenEncoder? = null
    private var udpServer: AndroidUdpLoopbackServer? = null
    private var sessionController: AndroidHostSessionController? = null
    private var powerLocks: HostPowerLocks? = null

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            stopHosting("Screen sharing stopped by system.")
            stopSelf()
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

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopHosting("Stopped sharing phone screen.")
            stopSelf()
            return START_NOT_STICKY
        }

        val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED) ?: Activity.RESULT_CANCELED
        val resultData = if (intent != null) {
            IntentCompat.getParcelableExtra(intent, EXTRA_RESULT_DATA, Intent::class.java)
        } else {
            null
        }
        if (resultCode != Activity.RESULT_OK || resultData == null) {
            stopHosting("Screen capture permission not granted.")
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundNotification()
        if (isSharing) {
            return START_NOT_STICKY
        }

        try {
            val store = PersistentNodeStore(filesDir)
            val identity = store.loadOrCreateIdentity()
            val trustStore = store.loadTrustStore()
            if (trustStore.allPeers().none { !it.revoked }) {
                stopHosting("Pair at least one PC before sharing this phone.")
                stopSelf()
                return START_NOT_STICKY
            }

            val snapshot = AndroidHardwareDiscovery.snapshotFromContext(this)
            val policyVerdict = evaluateHostSharePolicy(snapshot)
            if (!policyVerdict.allowed) {
                stopHosting(policyVerdict.reason)
                stopSelf()
                return START_NOT_STICKY
            }

            val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            val projection = mpm.getMediaProjection(resultCode, resultData)
                ?: throw IllegalStateException("MediaProjection unavailable.")
            projection.registerCallback(projectionCallback, mainHandler)
            mediaProjection = projection

            val locks = powerLocks ?: HostPowerLocks.fromContext(applicationContext).also { powerLocks = it }
            powerLockState = locks.acquire(keepScreenAwake = true)

            val metrics = resources.displayMetrics
            val (physW, physH) = realDisplaySize()
            val captureSize = ScreenCaptureGeometry.computeEncodedSize(
                displayWidth = physW,
                displayHeight = physH,
                maxLongEdge = 1280,
            )

            val translator = AndroidTouchGestureTranslator(
                screenWidthProvider = { realDisplaySize().first },
                screenHeightProvider = { realDisplaySize().second },
            )
            lateinit var controller: AndroidHostSessionController
            controller = AndroidHostSessionController(
                localPeerId = identity.peerId,
                trustStoreProvider = { store.loadTrustStoreCached() },
                videoWidthProvider = { captureSize.width },
                videoHeightProvider = { captureSize.height },
                videoFpsProvider = { 30 },
                videoBitrateKbpsProvider = { 2500 },
                isInputLiveProvider = { RigmeshInputAccessibilityService.isActiveForRemoteControl },
                gestureTranslator = translator,
                onAction = { action ->
                    mainHandler.post {
                        RigmeshInputAccessibilityService.instance?.executeAction(action)
                    }
                },
                onRequestKeyFrame = {
                    screenEncoder?.requestKeyFrame()
                },
            )
            sessionController = controller

            val server = AndroidUdpLoopbackServer(
                identity = identity,
                trustStore = trustStore,
                handler = { frame, peerId -> controller.handleFrame(frame, peerId) },
                datagramHandler = { bytes, peerId -> controller.handleDatagram(bytes, peerId) },
                enableStunResponder = true,
                trustStoreProvider = { store.loadTrustStoreCached() },
            )
            RigmeshNodeService.releaseUnattendedUdpHostForScreenShare()
            val boundPort = server.start(bindAddress = "0.0.0.0", port = HOST_UDP_PORT)
            udpServer = server

            RigmeshInputAccessibilityService.remoteControlAllowed = true

            val encoder = AndroidScreenEncoder(
                mediaProjection = projection,
                width = captureSize.width,
                height = captureSize.height,
                densityDpi = metrics.densityDpi,
                fps = 30,
                bitrateKbps = 2500,
                onEncodedFrame = { frame ->
                    val srv = udpServer ?: return@AndroidScreenEncoder
                    controller.broadcastVideoFrameBatch(frame) { peerId, frags ->
                        srv.sendDatagramsToPeer(peerId, frags)
                    }
                },
            )
            encoder.start()
            screenEncoder = encoder

            isSharing = true
            try {
                androidx.core.content.ContextCompat.startForegroundService(
                    this,
                    Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_SET_SCREEN_HOST
                        putExtra(RigmeshNodeService.EXTRA_SCREEN_SHARE_ACTIVE, true)
                    },
                )
            } catch (_: Exception) {
            }
            val mode = if (RigmeshInputAccessibilityService.isEnabled) "Video + Touch" else "Video Only (enable Accessibility for touch)"
            notifyState(
                true,
                "Sharing ${captureSize.width}x${captureSize.height} on UDP :$boundPort ($mode, ${powerLockState.summaryLabel()})",
            )
        } catch (t: Throwable) {
            stopHosting("Failed to start phone screen host: ${t.message ?: "error"}")
            stopSelf()
        }

        return START_NOT_STICKY
    }

    private fun startForegroundNotification() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Rigmesh Screen Sharing",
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
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, RigmeshHostStreamService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE,
        )

        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Rigmesh is sharing this phone screen")
            .setContentText("Encrypted UDP host active for paired devices. Tap Stop to end.")
            .setSmallIcon(android.R.drawable.ic_menu_view)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop Sharing", stopIntent)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun releasePowerLocks() {
        try {
            powerLockState = powerLocks?.release() ?: PowerLockState()
        } catch (_: Throwable) {
            powerLockState = PowerLockState()
        }
    }

    private fun stopHosting(message: String) {
        try {
            val keepUnattended = try {
                PersistentNodeStore(filesDir).loadAppPrefs().unattendedRemoteControl
            } catch (_: Exception) {
                false
            }
            if (!keepUnattended) {
                RigmeshInputAccessibilityService.remoteControlAllowed = false
            }
            isSharing = false
            sessionController?.clearAll()
            sessionController = null
            try {
                screenEncoder?.stop()
            } catch (_: Exception) {
            }
            screenEncoder = null
            try {
                mediaProjection?.unregisterCallback(projectionCallback)
            } catch (_: Exception) {
            }
            try {
                mediaProjection?.stop()
            } catch (_: Exception) {
            }
            mediaProjection = null
            try {
                udpServer?.close()
            } catch (_: Exception) {
            }
            udpServer = null
        } finally {
            releasePowerLocks()
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        if (RigmeshNodeService.isRunning) {
            try {
                startService(
                    Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_SET_SCREEN_HOST
                        putExtra(RigmeshNodeService.EXTRA_SCREEN_SHARE_ACTIVE, false)
                    },
                )
            } catch (_: Exception) {
            }
        }
        notifyState(false, message)
    }

    private fun notifyState(sharing: Boolean, message: String) {
        mainHandler.post {
            onStateChanged?.invoke(sharing, message)
        }
    }

    override fun onDestroy() {
        try {
            stopHosting("Phone screen sharing stopped.")
        } finally {
            releasePowerLocks()
            powerLocks = null
            super.onDestroy()
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_START = "org.valgorithms.rigmesh.action.START_HOST_STREAM"
        const val ACTION_STOP = "org.valgorithms.rigmesh.action.STOP_HOST_STREAM"
        const val EXTRA_RESULT_CODE = "result_code"
        const val EXTRA_RESULT_DATA = "result_data"
        const val HOST_UDP_PORT = 45120
        private const val CHANNEL_ID = "rigmesh_host_stream"
        private const val NOTIFICATION_ID = 45121

        @Volatile var isSharing: Boolean = false
        @Volatile var powerLockState: PowerLockState = PowerLockState()
        @Volatile var onStateChanged: ((Boolean, String) -> Unit)? = null

        fun defaultHostSharePolicy(): MobileSharePolicy = MobileSharePolicy(
            listenerEnabled = true,
            allowOnBattery = true,
            minBatteryPercent = 25,
            pauseOnThermalModerate = true,
            wifiOnly = true,
        )

        fun evaluateHostSharePolicy(
            snapshot: HardwareSnapshot,
            policy: MobileSharePolicy = defaultHostSharePolicy(),
        ): PolicyVerdict = policy.evaluateSharing(
            batteryPercent = snapshot.batteryPercent,
            isCharging = snapshot.isCharging,
            thermalStatus = snapshot.thermalStatus,
            onWifi = snapshot.onWifi,
        )
    }
}
