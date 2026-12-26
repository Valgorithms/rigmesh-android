package org.valgorithms.rigmesh.service

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.os.PowerManager

/**
 * Minimal lock handle seam so [HostPowerLocks] acquire/release behavior can be verified
 * deterministically in offline JVM unit tests without an Android runtime.
 */
interface PowerLockHandle {
    val isHeld: Boolean
    fun acquire()
    fun release()
}

/**
 * Snapshot of active CPU, Wi-Fi, and display keep-awake locks for foreground host services.
 */
data class PowerLockState(
    val wakeLockHeld: Boolean = false,
    val wifiLockHeld: Boolean = false,
    val screenLockHeld: Boolean = false,
) {
    val anyHeld: Boolean get() = wakeLockHeld || wifiLockHeld || screenLockHeld
    val allHeld: Boolean get() = wakeLockHeld && wifiLockHeld
    val allWithScreenHeld: Boolean get() = wakeLockHeld && wifiLockHeld && screenLockHeld

    fun summaryLabel(): String {
        val parts = mutableListOf<String>()
        if (wakeLockHeld) parts.add("Wake")
        if (wifiLockHeld) parts.add("WiFi")
        if (screenLockHeld) parts.add("Screen")
        return if (parts.isEmpty()) "no power lock" else "${parts.joinToString("+")} lock"
    }
}

/**
 * Pure-JVM policy helper bounding remote `agent_keep_awake` leases and deciding when the
 * background host service should hold the screen keep-awake lock.
 */
object KeepAwakeLeasePolicy {
    const val MIN_LEASE_SECONDS: Int = 30
    const val DEFAULT_LEASE_SECONDS: Int = 600
    const val MAX_LEASE_SECONDS: Int = 1_800

    fun clampLeaseSeconds(requestedSeconds: Int): Int =
        clampLeaseSeconds(requestedSeconds.toLong())

    fun clampLeaseSeconds(requestedSeconds: Long): Int =
        requestedSeconds.coerceIn(MIN_LEASE_SECONDS.toLong(), MAX_LEASE_SECONDS.toLong()).toInt()

    fun shouldHoldScreenAwake(
        prefEnabled: Boolean,
        remoteLeaseRemainingSeconds: Long,
        emergencyStopped: Boolean,
        anyHostServiceActive: Boolean,
    ): Boolean {
        if (emergencyStopped) {
            return false
        }
        if (remoteLeaseRemainingSeconds > 0L) {
            return true
        }
        return prefEnabled && anyHostServiceActive
    }
}

/**
 * Manages non-reference-counted [PowerManager.PARTIAL_WAKE_LOCK], [WifiManager.WifiLock],
 * and optional [PowerManager.SCREEN_DIM_WAKE_LOCK] (with [PowerManager.ON_AFTER_RELEASE])
 * locks while Rigmesh host services are actively streaming or hosting so UDP :45120 and
 * MediaProjection do not stall or get revoked when Android's display timeout expires.
 *
 * Every acquire/release call is idempotent and isolated per lock so an OEM quirk or runtime error
 * on one lock never leaks or prevents releasing the others.
 */
class HostPowerLocks(
    private val wakeLock: PowerLockHandle?,
    private val wifiLock: PowerLockHandle?,
    private val screenLock: PowerLockHandle? = null,
) {
    @Synchronized
    fun acquire(keepScreenAwake: Boolean = false): PowerLockState {
        try {
            if (wakeLock != null && !wakeLock.isHeld) {
                wakeLock.acquire()
            }
        } catch (_: Throwable) {
        }
        try {
            if (wifiLock != null && !wifiLock.isHeld) {
                wifiLock.acquire()
            }
        } catch (_: Throwable) {
        }
        if (keepScreenAwake) {
            try {
                if (screenLock != null && !screenLock.isHeld) {
                    screenLock.acquire()
                }
            } catch (_: Throwable) {
            }
        } else {
            try {
                if (screenLock != null && screenLock.isHeld) {
                    screenLock.release()
                }
            } catch (_: Throwable) {
            }
        }
        return state()
    }

    @Synchronized
    fun acquireScreenAndCpu(): PowerLockState {
        try {
            if (wakeLock != null && !wakeLock.isHeld) {
                wakeLock.acquire()
            }
        } catch (_: Throwable) {
        }
        try {
            if (screenLock != null && !screenLock.isHeld) {
                screenLock.acquire()
            }
        } catch (_: Throwable) {
        }
        return state()
    }

    @Synchronized
    fun releaseScreenOnly(): PowerLockState {
        try {
            if (screenLock != null && screenLock.isHeld) {
                screenLock.release()
            }
        } catch (_: Throwable) {
        }
        return state()
    }

    @Synchronized
    fun release(): PowerLockState {
        try {
            if (screenLock != null && screenLock.isHeld) {
                screenLock.release()
            }
        } catch (_: Throwable) {
        }
        try {
            if (wifiLock != null && wifiLock.isHeld) {
                wifiLock.release()
            }
        } catch (_: Throwable) {
        }
        try {
            if (wakeLock != null && wakeLock.isHeld) {
                wakeLock.release()
            }
        } catch (_: Throwable) {
        }
        return state()
    }

    @Synchronized
    fun state(): PowerLockState {
        val wake = try {
            wakeLock?.isHeld == true
        } catch (_: Throwable) {
            false
        }
        val wifi = try {
            wifiLock?.isHeld == true
        } catch (_: Throwable) {
            false
        }
        val screen = try {
            screenLock?.isHeld == true
        } catch (_: Throwable) {
            false
        }
        return PowerLockState(
            wakeLockHeld = wake,
            wifiLockHeld = wifi,
            screenLockHeld = screen,
        )
    }

    companion object {
        const val DEFAULT_TAG_PREFIX = "rigmesh:host-stream"

        /**
         * On Android 14+ (API 34+), WIFI_MODE_FULL_HIGH_PERF is deprecated and remapped by the
         * platform to WIFI_MODE_FULL_LOW_LATENCY. On API 26..33, WIFI_MODE_FULL_HIGH_PERF remains
         * active even when the screen locks or another app is in front of the foreground service.
         */
        @Suppress("DEPRECATION")
        @SuppressLint("InlinedApi")
        fun preferredWifiLockMode(sdkInt: Int = Build.VERSION.SDK_INT): Int =
            if (sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            } else {
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            }

        @Suppress("DEPRECATION")
        @SuppressLint("WakelockTimeout")
        fun fromContext(
            context: Context,
            tagPrefix: String = DEFAULT_TAG_PREFIX,
            includeWifiLock: Boolean = true,
            includeScreenLock: Boolean = true,
        ): HostPowerLocks {
            val appCtx = context.applicationContext ?: context
            val pm = try {
                appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
            } catch (_: Throwable) {
                null
            }

            val wakeHandle = try {
                val wl = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$tagPrefix:cpu")?.apply {
                    setReferenceCounted(false)
                }
                wl?.let { lock ->
                    object : PowerLockHandle {
                        override val isHeld: Boolean get() = lock.isHeld
                        override fun acquire() {
                            lock.acquire()
                        }

                        override fun release() {
                            lock.release()
                        }
                    }
                }
            } catch (_: Throwable) {
                null
            }

            val wifiHandle = if (!includeWifiLock) {
                null
            } else {
                try {
                    val wm = appCtx.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                    val wl = wm?.createWifiLock(preferredWifiLockMode(), "$tagPrefix:wifi")?.apply {
                        setReferenceCounted(false)
                    }
                    wl?.let { lock ->
                        object : PowerLockHandle {
                            override val isHeld: Boolean get() = lock.isHeld
                            override fun acquire() {
                                lock.acquire()
                            }

                            override fun release() {
                                lock.release()
                            }
                        }
                    }
                } catch (_: Throwable) {
                    null
                }
            }

            // SCREEN_DIM_WAKE_LOCK | ON_AFTER_RELEASE keeps an already-awake screen from sleeping
            // across apps during active hosting without requesting ACQUIRE_CAUSES_WAKEUP.
            val screenHandle = if (!includeScreenLock) {
                null
            } else {
                try {
                    val sl = pm?.newWakeLock(
                        PowerManager.SCREEN_DIM_WAKE_LOCK or PowerManager.ON_AFTER_RELEASE,
                        "$tagPrefix:screen",
                    )?.apply {
                        setReferenceCounted(false)
                    }
                    sl?.let { lock ->
                        object : PowerLockHandle {
                            override val isHeld: Boolean get() = lock.isHeld
                            override fun acquire() {
                                lock.acquire()
                            }

                            override fun release() {
                                lock.release()
                            }
                        }
                    }
                } catch (_: Throwable) {
                    null
                }
            }

            return HostPowerLocks(
                wakeLock = wakeHandle,
                wifiLock = wifiHandle,
                screenLock = screenHandle,
            )
        }
    }
}
