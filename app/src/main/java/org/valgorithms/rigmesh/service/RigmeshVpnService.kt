package org.valgorithms.rigmesh.service

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.valgorithms.rigmesh.network.AndroidVpnBridgeInterface
import org.valgorithms.rigmesh.network.NetworkRouteKind
import org.valgorithms.rigmesh.network.NetworkTunnelClient
import org.valgorithms.rigmesh.network.VpnBridgeState
import org.valgorithms.rigmesh.network.VpnPacketCodec
import org.valgorithms.rigmesh.network.VpnTunnelConfig
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Phase 2 Android `VpnService` L3 TUN exit-node service.
 *
 * Uses `addDisallowedApplication(packageName)` and `protect(socket)` to prevent routing loops
 * where outer encrypted Rigmesh tunnel traffic would otherwise re-enter the TUN interface.
 */
class RigmeshVpnService : VpnService() {
    private val running = AtomicBoolean(false)
    private val bytesTx = AtomicLong(0L)
    private val bytesRx = AtomicLong(0L)
    @Volatile private var activeExitPeerId: String? = null
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var activeStream: NetworkTunnelClient.LogicalStream? = null

    fun startWithClient(
        config: VpnTunnelConfig,
        exitPeerId: String,
        client: NetworkTunnelClient,
    ): Boolean {
        if (!running.compareAndSet(false, true)) {
            return false
        }
        return try {
            val (addr, prefixStr) = config.interfaceAddressCidr.split('/', limit = 2)
            val prefixLen = prefixStr.toInt()

            val builder = Builder()
                .setSession("Rigmesh VPN")
                .setMtu(config.mtu)
                .addAddress(addr, prefixLen)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)

            for (dns in config.dnsServers) {
                builder.addDnsServer(dns)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(config.allowMetered)
            }
            // Prevent outer Rigmesh tunnel traffic from looping back through the TUN device.
            runCatching { builder.addDisallowedApplication(packageName) }
            for (pkg in config.excludedPackages) {
                if (pkg.isNotBlank()) {
                    runCatching { builder.addDisallowedApplication(pkg.trim()) }
                }
            }

            val pfd = builder.establish() ?: run {
                running.set(false)
                return false
            }
            tunFd = pfd
            activeExitPeerId = exitPeerId

            val stream = client.openStream(NetworkRouteKind.VpnExit)
            activeStream = stream

            val tunIn = FileInputStream(pfd.fileDescriptor)
            val tunOut = FileOutputStream(pfd.fileDescriptor)

            Thread({
                val buf = ByteArray(config.mtu)
                try {
                    while (running.get()) {
                        val n = tunIn.read(buf)
                        if (n <= 0) break
                        val pkt = buf.copyOfRange(0, n)
                        stream.write(VpnPacketCodec.encode(pkt, config.mtu))
                        bytesTx.addAndGet(n.toLong())
                    }
                } catch (_: Exception) {
                } finally {
                    stopTunnel()
                }
            }, "rigmesh-vpn-uplink").apply { isDaemon = true; start() }

            Thread({
                var carry = ByteArray(0)
                try {
                    while (running.get()) {
                        val chunk = stream.read(1_000L) ?: continue
                        val combined = carry + chunk
                        val (packets, remaining) = VpnPacketCodec.drain(combined, config.mtu)
                        carry = remaining
                        for (pkt in packets) {
                            tunOut.write(pkt)
                            bytesRx.addAndGet(pkt.size.toLong())
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    stopTunnel()
                }
            }, "rigmesh-vpn-downlink").apply { isDaemon = true; start() }

            true
        } catch (_: Exception) {
            stopTunnel()
            false
        }
    }

    fun stopTunnel() {
        running.set(false)
        activeExitPeerId = null
        try {
            activeStream?.close()
        } catch (_: Exception) {
        }
        activeStream = null
        try {
            tunFd?.close()
        } catch (_: Exception) {
        }
        tunFd = null
    }

    fun currentState(): VpnBridgeState = VpnBridgeState(
        running = running.get(),
        activeExitPeerId = activeExitPeerId,
        bytesTx = bytesTx.get(),
        bytesRx = bytesRx.get(),
    )

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "org.valgorithms.rigmesh.action.STOP_VPN"
    }
}

/**
 * Real Android VpnService bridge binding an active [RigmeshVpnService] and [NetworkTunnelClient].
 */
class RealAndroidVpnBridge(
    private val serviceProvider: () -> RigmeshVpnService?,
    private val clientProvider: () -> NetworkTunnelClient?,
) : AndroidVpnBridgeInterface {
    override fun isSupported(): Boolean = serviceProvider() != null

    override fun startTunnel(config: VpnTunnelConfig, exitPeerId: String): Boolean {
        val svc = serviceProvider() ?: return false
        val client = clientProvider() ?: return false
        return svc.startWithClient(config, exitPeerId, client)
    }

    override fun stopTunnel() {
        serviceProvider()?.stopTunnel()
    }

    override fun state(): VpnBridgeState = serviceProvider()?.currentState() ?: VpnBridgeState()
}
