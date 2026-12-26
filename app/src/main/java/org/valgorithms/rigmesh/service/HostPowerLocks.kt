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
 * Snapshot of active CPU/Wi-Fi power locks for foreground host streaming.
 */
data class PowerLockState(
    val wakeLockHeld: Boolean = false,
    val wifiLockHeld: Boolean = false,
) {
    val anyHeld: Boolean get() = wakeLockHeld || wifiLockHeld
    val allHeld: Boolean get() = wakeLockHeld && wifiLockHeld

    fun summaryLabel(): String = when {
        allHeld -> "Wake+WiFi lock"
        wakeLockHeld -> "Wake lock"
        wifiLockHeld -> "WiFi lock"
        else -> "no power lock"
    }
}

/**
 * Manages a non-reference-counted [PowerManager.PARTIAL_WAKE_LOCK] and [WifiManager.WifiLock]
 * while [RigmeshHostStreamService] is actively streaming so UDP :45120 does not stall under
 * Battery Saver or screen lock.
 *
 * Every acquire/release call is idempotent and isolated per lock so an OEM quirk or runtime error
 * on one lock never leaks or prevents releasing the other.
 */
class HostPowerLocks(
    private val wakeLock: PowerLockHandle?,
    private val wifiLock: PowerLockHandle?,
) {
    @Synchronized
    fun acquire(): PowerLockState {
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
        return state()
    }

    @Synchronized
    fun release(): PowerLockState {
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
        return PowerLockState(wakeLockHeld = wake, wifiLockHeld = wifi)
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

        @SuppressLint("WakelockTimeout")
        fun fromContext(
            context: Context,
            tagPrefix: String = DEFAULT_TAG_PREFIX,
        ): HostPowerLocks {
            val appCtx = context.applicationContext ?: context
            val wakeHandle = try {
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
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

            val wifiHandle = try {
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

            return HostPowerLocks(wakeLock = wakeHandle, wifiLock = wifiHandle)
        }
    }
}
