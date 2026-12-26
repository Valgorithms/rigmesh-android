package org.valgorithms.rigmesh.service

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.valgorithms.rigmesh.network.AndroidVpnBridgeInterface
import org.valgorithms.rigmesh.network.NetworkRouteKind
import org.valgorithms.rigmesh.network.NetworkTunnelClient
import org.valgorithms.rigmesh.network.TrafficProfile
import org.valgorithms.rigmesh.network.VpnBridgeState
import org.valgorithms.rigmesh.network.VpnPacketCodec
import org.valgorithms.rigmesh.network.VpnTunnelConfig
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.PersistentNodeStore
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
    @Volatile private var ownedClient: NetworkTunnelClient? = null
    @Volatile private var lastStatusMessage: String = "VPN stopped."

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
    }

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

            for (route in config.routes) {
                val (routeAddr, routePrefixStr) = route.split('/', limit = 2)
                builder.addRoute(routeAddr, routePrefixStr.toInt())
            }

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
                notifyState("VPN permission denied or TUN interface failed to establish.")
                return false
            }
            tunFd = pfd
            activeExitPeerId = exitPeerId

            val stream = client.openStream(NetworkRouteKind.VpnExit)
            activeStream = stream

            val tunIn = FileInputStream(pfd.fileDescriptor)
            val tunOut = FileOutputStream(pfd.fileDescriptor)
            notifyState("VPN running (routes: ${config.routes.joinToString(", ")}, MTU ${config.mtu}).")

            Thread({
                val buf = ByteArray(config.mtu)
                var reason = "VPN uplink EOF"
                try {
                    while (running.get()) {
                        val n = try {
                            tunIn.read(buf)
                        } catch (e: java.io.IOException) {
                            val em = e.message?.lowercase().orEmpty()
                            if (em.contains("eagain") || em.contains("try again") || em.contains("interrupted")) {
                                Thread.sleep(10L)
                                continue
                            }
                            throw e
                        }
                        if (n == 0) {
                            Thread.sleep(10L)
                            continue
                        }
                        if (n < 0) {
                            reason = "VPN uplink EOF (n=$n)"
                            break
                        }
                        val pkt = buf.copyOfRange(0, n)
                        stream.write(VpnPacketCodec.encode(pkt, config.mtu))
                        bytesTx.addAndGet(n.toLong())
                    }
                } catch (e: Exception) {
                    val detail = PrivacySanitizer.sanitizeString(e.message ?: e.javaClass.simpleName)
                    reason = "VPN uplink error: ${e.javaClass.simpleName}: $detail"
                } finally {
                    if (running.get()) {
                        stopTunnel(reason)
                    }
                }
            }, "rigmesh-vpn-uplink").apply { isDaemon = true; start() }

            Thread({
                var carry = ByteArray(0)
                var reason = "VPN downlink stopped"
                try {
                    while (running.get()) {
                        when (val result = stream.readOrEof(1_000L)) {
                            is NetworkTunnelClient.StreamReadResult.Data -> {
                                val combined = carry + result.bytes
                                val (packets, remaining) = VpnPacketCodec.drain(combined, config.mtu)
                                carry = remaining
                                for (pkt in packets) {
                                    tunOut.write(pkt)
                                    bytesRx.addAndGet(pkt.size.toLong())
                                }
                            }
                            NetworkTunnelClient.StreamReadResult.Timeout -> continue
                            NetworkTunnelClient.StreamReadResult.Eof -> break
                        }
                    }
                } catch (e: Exception) {
                    val detail = PrivacySanitizer.sanitizeString(e.message ?: e.javaClass.simpleName)
                    reason = "VPN downlink error: ${e.javaClass.simpleName}: $detail"
                } finally {
                    if (running.get()) {
                        stopTunnel(reason)
                    }
                }
            }, "rigmesh-vpn-downlink").apply { isDaemon = true; start() }

            true
        } catch (e: Exception) {
            val detail = PrivacySanitizer.sanitizeString(e.message ?: e.javaClass.simpleName)
            stopTunnel("VPN start failed: ${e.javaClass.simpleName}: $detail")
            false
        }
    }

    fun stopTunnel(statusMessage: String = "VPN stopped.") {
        val wasRunning = running.getAndSet(false)
        val tx = bytesTx.get()
        val rx = bytesRx.get()
        activeExitPeerId = null
        try {
            activeStream?.close()
        } catch (_: Exception) {
        }
        activeStream = null
        try {
            ownedClient?.close()
        } catch (_: Exception) {
        }
        ownedClient = null
        try {
            tunFd?.close()
        } catch (_: Exception) {
        }
        tunFd = null
        if (wasRunning || statusMessage != "VPN stopped.") {
            notifyState("$statusMessage (tx=${tx}B, rx=${rx}B)")
        } else {
            notifyState(statusMessage)
        }
    }

    fun currentState(): VpnBridgeState = VpnBridgeState(
        running = running.get(),
        activeExitPeerId = activeExitPeerId,
        bytesTx = bytesTx.get(),
        bytesRx = bytesRx.get(),
    )

    private fun notifyState(message: String) {
        lastStatusMessage = message
        onStateChanged?.invoke(currentState(), message)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel("VPN stopped.")
                stopSelf()
                return START_NOT_STICKY
            }

            ACTION_START -> {
                val host = intent.getStringExtra(EXTRA_HOST)?.trim().orEmpty()
                val port = intent.getIntExtra(EXTRA_PORT, 0)
                val useTls = intent.getBooleanExtra(EXTRA_USE_TLS, true)
                val profileName = intent.getStringExtra(EXTRA_PROFILE)
                val exitPeerId = intent.getStringExtra(EXTRA_EXIT_PEER_ID)?.trim().orEmpty()
                val scopedTestOnly = intent.getBooleanExtra(EXTRA_SCOPED_TEST_ONLY, true)

                if (host.isEmpty() || port !in 1..65_535) {
                    notifyState("VPN start rejected: invalid host or port.")
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (running.get() || ownedClient != null) {
                    return START_STICKY
                }

                notifyState("Connecting encrypted VPN tunnel (port $port, TLS=$useTls)...")
                Thread({
                    var client: NetworkTunnelClient? = null
                    try {
                        val store = PersistentNodeStore(filesDir)
                        val identity = store.loadOrCreateIdentity()
                        val trustStore = store.loadTrustStore()
                        val profile = TrafficProfile.fromWireName(profileName)
                            ?: if (useTls) TrafficProfile.PublicWifi else TrafficProfile.DirectLan

                        client = NetworkTunnelClient(identity, trustStore, profile = profile)
                        ownedClient = client
                        client.connect(
                            host = host,
                            port = port,
                            useOuterTls = useTls,
                            socketProtector = { sock -> protect(sock) },
                        )

                        val routes = if (scopedTestOnly) {
                            listOf("93.184.216.34/32")
                        } else {
                            listOf("0.0.0.0/0", "::/0")
                        }
                        val config = VpnTunnelConfig(
                            interfaceAddressCidr = "10.88.0.2/32",
                            dnsServers = listOf("1.1.1.1"),
                            mtu = 1280,
                            routes = routes,
                        )
                        val ok = startWithClient(config, exitPeerId.ifEmpty { "paired-host" }, client)
                        if (!ok) {
                            ownedClient?.close()
                            ownedClient = null
                            stopSelf()
                        }
                    } catch (e: Exception) {
                        val detail = PrivacySanitizer.sanitizeString(e.message ?: "error")
                        runCatching { client?.close() }
                        ownedClient = null
                        stopTunnel("VPN connect failed: $detail")
                        stopSelf()
                    }
                }, "rigmesh-vpn-connect").apply {
                    isDaemon = true
                    start()
                }
                return START_STICKY
            }

            else -> return START_STICKY
        }
    }

    override fun onDestroy() {
        stopTunnel("VPN stopped.")
        if (activeInstance === this) {
            activeInstance = null
        }
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "org.valgorithms.rigmesh.action.START_VPN"
        const val ACTION_STOP = "org.valgorithms.rigmesh.action.STOP_VPN"
        const val EXTRA_HOST = "host"
        const val EXTRA_PORT = "port"
        const val EXTRA_USE_TLS = "use_tls"
        const val EXTRA_PROFILE = "profile"
        const val EXTRA_EXIT_PEER_ID = "exit_peer_id"
        const val EXTRA_SCOPED_TEST_ONLY = "scoped_test_only"

        @Volatile var activeInstance: RigmeshVpnService? = null
        @Volatile var onStateChanged: ((VpnBridgeState, String) -> Unit)? = null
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
