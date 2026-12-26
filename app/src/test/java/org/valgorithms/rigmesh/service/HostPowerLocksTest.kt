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

    @Test
    fun acquiresAndReleasesScreenLockAlongsideWakeAndWifiLocks() {
        val wake = FakeLockHandle()
        val wifi = FakeLockHandle()
        val screen = FakeLockHandle()
        val locks = HostPowerLocks(wakeLock = wake, wifiLock = wifi, screenLock = screen)

        val noScreen = locks.acquire(keepScreenAwake = false)
        assertTrue(noScreen.allHeld)
        assertFalse(noScreen.screenLockHeld)
        assertFalse(noScreen.allWithScreenHeld)
        assertEquals("Wake+WiFi lock", noScreen.summaryLabel())
        assertEquals(0, screen.acquireCalls)

        val withScreen = locks.acquire(keepScreenAwake = true)
        assertTrue(withScreen.allWithScreenHeld)
        assertEquals("Wake+WiFi+Screen lock", withScreen.summaryLabel())
        assertEquals(1, screen.acquireCalls)

        // Switching keepScreenAwake back to false releases only the screen lock.
        val screenReleased = locks.acquire(keepScreenAwake = false)
        assertTrue(screenReleased.allHeld)
        assertFalse(screenReleased.screenLockHeld)
        assertEquals(1, screen.releaseCalls)

        val screenAndCpu = locks.acquireScreenAndCpu()
        assertTrue(screenAndCpu.wakeLockHeld)
        assertTrue(screenAndCpu.screenLockHeld)
        assertEquals(2, screen.acquireCalls)

        val afterScreenOnlyRelease = locks.releaseScreenOnly()
        assertFalse(afterScreenOnlyRelease.screenLockHeld)
        assertTrue(afterScreenOnlyRelease.wakeLockHeld)

        val allReleased = locks.release()
        assertFalse(allReleased.anyHeld)
        assertEquals("no power lock", allReleased.summaryLabel())
    }

    @Test
    fun keepAwakeLeasePolicyClampsDurationsAndHonorsEmergencyStop() {
        assertEquals(KeepAwakeLeasePolicy.MIN_LEASE_SECONDS, KeepAwakeLeasePolicy.clampLeaseSeconds(0))
        assertEquals(KeepAwakeLeasePolicy.MIN_LEASE_SECONDS, KeepAwakeLeasePolicy.clampLeaseSeconds(-50))
        assertEquals(300, KeepAwakeLeasePolicy.clampLeaseSeconds(300))
        assertEquals(KeepAwakeLeasePolicy.MAX_LEASE_SECONDS, KeepAwakeLeasePolicy.clampLeaseSeconds(99_999))
        assertEquals(KeepAwakeLeasePolicy.MAX_LEASE_SECONDS, KeepAwakeLeasePolicy.clampLeaseSeconds(4_294_967_296L))

        // Preference alone holds only when at least one host service is active.
        assertFalse(KeepAwakeLeasePolicy.shouldHoldScreenAwake(prefEnabled = true, remoteLeaseRemainingSeconds = 0L, emergencyStopped = false, anyHostServiceActive = false))
        assertTrue(KeepAwakeLeasePolicy.shouldHoldScreenAwake(prefEnabled = true, remoteLeaseRemainingSeconds = 0L, emergencyStopped = false, anyHostServiceActive = true))

        // Active remote lease holds even when pref is false.
        assertTrue(KeepAwakeLeasePolicy.shouldHoldScreenAwake(prefEnabled = false, remoteLeaseRemainingSeconds = 120L, emergencyStopped = false, anyHostServiceActive = false))

        // Emergency stop always blocks keep-awake.
        assertFalse(KeepAwakeLeasePolicy.shouldHoldScreenAwake(prefEnabled = true, remoteLeaseRemainingSeconds = 600L, emergencyStopped = true, anyHostServiceActive = true))
    }

    @Test
    fun nodeServiceSyncHoldsNetworkAndOptionalScreenLocksAndReleasesIdempotently() {
        assertFalse(RigmeshNodeService.shouldHoldNetworkPowerLocks(false, false, false))
        assertTrue(RigmeshNodeService.shouldHoldNetworkPowerLocks(true, false, false))
        assertTrue(RigmeshNodeService.shouldHoldNetworkPowerLocks(false, true, false))
        assertTrue(RigmeshNodeService.shouldHoldNetworkPowerLocks(false, false, true))
        assertTrue(RigmeshNodeService.shouldHoldNetworkPowerLocks(true, true, true))

        val wake = FakeLockHandle()
        val wifi = FakeLockHandle()
        val screen = FakeLockHandle()
        val locks = HostPowerLocks(wakeLock = wake, wifiLock = wifi, screenLock = screen)

        // Idle -> stays released.
        assertFalse(RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = false, holdScreenAwake = false).anyHeld)
        assertEquals(0, wake.acquireCalls)
        assertEquals(0, wifi.acquireCalls)
        assertEquals(0, screen.acquireCalls)

        // Network listener active without keep-awake -> holds Wake+WiFi, not Screen.
        val netOnly = RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = true, holdScreenAwake = false)
        assertTrue(netOnly.allHeld)
        assertFalse(netOnly.screenLockHeld)
        assertEquals(1, wake.acquireCalls)
        assertEquals(1, wifi.acquireCalls)
        assertEquals(0, screen.acquireCalls)

        // Repeated call is idempotent.
        assertTrue(RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = true, holdScreenAwake = false).allHeld)
        assertEquals(1, wake.acquireCalls)
        assertEquals(1, wifi.acquireCalls)

        // Enabling keep-awake adds Screen lock while retaining Wake+WiFi.
        val netAndScreen = RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = true, holdScreenAwake = true)
        assertTrue(netAndScreen.allWithScreenHeld)
        assertEquals(1, screen.acquireCalls)

        // Clearing keep-awake releases only Screen lock.
        val backToNet = RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = true, holdScreenAwake = false)
        assertTrue(backToNet.allHeld)
        assertFalse(backToNet.screenLockHeld)
        assertEquals(1, screen.releaseCalls)
        assertEquals(0, wake.releaseCalls)
        assertEquals(0, wifi.releaseCalls)

        // All stopped -> releases everything idempotently.
        assertFalse(RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = false, holdScreenAwake = false).anyHeld)
        assertFalse(RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = false, holdScreenAwake = false).anyHeld)
        assertEquals(1, wake.releaseCalls)
        assertEquals(1, wifi.releaseCalls)

        // Screen-only keep-awake lease acquires CPU+Screen.
        val leaseOnly = RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = false, holdScreenAwake = true)
        assertTrue(leaseOnly.wakeLockHeld)
        assertTrue(leaseOnly.screenLockHeld)
        assertFalse(RigmeshNodeService.syncNodePowerLocks(locks, holdNetworkLocks = false, holdScreenAwake = false).anyHeld)

        // Null lock container returns released state safely.
        assertFalse(RigmeshNodeService.syncNodePowerLocks(null, holdNetworkLocks = true, holdScreenAwake = true).anyHeld)
    }
}
