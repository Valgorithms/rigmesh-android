package org.valgorithms.rigmesh.service

import android.app.Service
import android.content.Intent
import android.os.IBinder
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.vgpu.AndroidWorkerServer

class RigmeshNodeService : Service() {
    private var workerServer: AndroidWorkerServer? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopWorker()
            stopSelf()
            return START_NOT_STICKY
        }

        if (workerServer == null) {
            val store = PersistentNodeStore(filesDir)
            val identity = store.loadOrCreateIdentity()
            val trustStore = store.loadTrustStore()
            val server = AndroidWorkerServer(
                identity = identity,
                trustStore = trustStore,
                inventoryProvider = { AndroidHardwareDiscovery.discover(applicationContext) },
                policyProvider = {
                    MobileSharePolicy(
                        listenerEnabled = true,
                        allowOnBattery = false,
                        wifiOnly = true,
                    )
                },
                snapshotProvider = { AndroidHardwareDiscovery.snapshotFromContext(applicationContext) },
            )
            server.start(bindAddress = "127.0.0.1", port = 0)
            workerServer = server
        }
        return START_NOT_STICKY
    }

    private fun stopWorker() {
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
    }
}
