package org.valgorithms.rigmesh.service

import android.net.wifi.WifiManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HostPowerLocksTest {

    private class FakeLockHandle(
        private val throwOnAcquire: Throwable? = null,
        private val throwOnRelease: Throwable? = null,
    ) : PowerLockHandle {
        override var isHeld: Boolean = false
            private set
        var acquireCalls: Int = 0
            private set
        var releaseCalls: Int = 0
            private set

        override fun acquire() {
            acquireCalls++
            throwOnAcquire?.let { throw it }
            isHeld = true
        }

        override fun release() {
            releaseCalls++
            throwOnRelease?.let { throw it }
            isHeld = false
        }
    }

    @Test
    fun acquiresAndReleasesBothLocksCleanly() {
        val wake = FakeLockHandle()
        val wifi = FakeLockHandle()
        val locks = HostPowerLocks(wakeLock = wake, wifiLock = wifi)

        assertFalse(locks.state().anyHeld)
        assertEquals("no power lock", locks.state().summaryLabel())

        val acquired = locks.acquire()
        assertTrue(acquired.wakeLockHeld)
        assertTrue(acquired.wifiLockHeld)
        assertTrue(acquired.allHeld)
        assertEquals("Wake+WiFi lock", acquired.summaryLabel())
        assertEquals(1, wake.acquireCalls)
        assertEquals(1, wifi.acquireCalls)

        val released = locks.release()
        assertFalse(released.wakeLockHeld)
        assertFalse(released.wifiLockHeld)
        assertFalse(released.anyHeld)
        assertEquals(1, wake.releaseCalls)
        assertEquals(1, wifi.releaseCalls)
    }

    @Test
    fun acquireAndReleaseAreIdempotent() {
        val wake = FakeLockHandle()
        val wifi = FakeLockHandle()
        val locks = HostPowerLocks(wakeLock = wake, wifiLock = wifi)

        locks.acquire()
        locks.acquire()
        assertEquals(1, wake.acquireCalls)
        assertEquals(1, wifi.acquireCalls)

        locks.release()
        locks.release()
        assertEquals(1, wake.releaseCalls)
        assertEquals(1, wifi.releaseCalls)
    }

    @Test
    fun isolatesFailuresDuringAcquireAndRelease() {
        val wake = FakeLockHandle()
        val brokenWifi = FakeLockHandle(throwOnAcquire = SecurityException("missing permission"))
        val locks = HostPowerLocks(wakeLock = wake, wifiLock = brokenWifi)

        val state = locks.acquire()
        assertTrue(state.wakeLockHeld)
        assertFalse(state.wifiLockHeld)
        assertTrue(state.anyHeld)
        assertFalse(state.allHeld)
        assertEquals("Wake lock", state.summaryLabel())

        val released = locks.release()
        assertFalse(released.wakeLockHeld)
        assertEquals(1, wake.releaseCalls)

        val wake2 = FakeLockHandle()
        val throwingReleaseWifi = FakeLockHandle(throwOnRelease = RuntimeException("under-locked"))
        val locks2 = HostPowerLocks(wakeLock = wake2, wifiLock = throwingReleaseWifi)
        assertTrue(locks2.acquire().allHeld)

        val afterRelease = locks2.release()
        assertFalse(afterRelease.wakeLockHeld)
        assertEquals(1, wake2.releaseCalls)
        assertEquals(1, throwingReleaseWifi.releaseCalls)
    }

    @Test
    fun handlesNullHandlesSafely() {
        val none = HostPowerLocks(wakeLock = null, wifiLock = null)
        assertFalse(none.acquire().anyHeld)
        assertFalse(none.release().anyHeld)

        val wifiOnly = HostPowerLocks(wakeLock = null, wifiLock = FakeLockHandle())
        val acquired = wifiOnly.acquire()
        assertFalse(acquired.wakeLockHeld)
        assertTrue(acquired.wifiLockHeld)
        assertEquals("WiFi lock", acquired.summaryLabel())
        assertFalse(wifiOnly.release().anyHeld)
    }

    @Test
    @Suppress("DEPRECATION")
    fun selectsAppropriateWifiLockModeAcrossAndroidApiLevels() {
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, HostPowerLocks.preferredWifiLockMode(26))
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, HostPowerLocks.preferredWifiLockMode(29))
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, HostPowerLocks.preferredWifiLockMode(33))
        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, HostPowerLocks.preferredWifiLockMode(34))
        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, HostPowerLocks.preferredWifiLockMode(35))
    }
}
