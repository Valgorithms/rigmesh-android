package org.valgorithms.rigmesh.network

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import androidx.core.content.ContextCompat
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.SecureSession
import org.valgorithms.rigmesh.security.TrustStore
import java.io.IOException
import java.util.UUID

/**
 * Paired Bluetooth peer entry. Raw Bluetooth MAC addresses (`address`) MUST NOT be logged
 * or exposed in public-safe summaries; use [toSafeSummary] for UI labels and diagnostics.
 */
data class PairedBluetoothPeer(
    val displayName: String,
    val address: String,
) {
    fun toSafeSummary(): String {
        val cleaned = PrivacySanitizer.sanitizeString(displayName.trim())
        return cleaned.ifEmpty { "Bluetooth Device" }
    }

    override fun toString(): String =
        "PairedBluetoothPeer(displayName=${toSafeSummary()}, address=[REDACTED_MAC])"
}

/**
 * Android Bluetooth PAN detection and Bluetooth RFCOMM Serial Port Profile (SPP) tunnel dialer.
 *
 * Uses the canonical Rigmesh SPP service UUID shared with PHP/C `rigmesh_bt_bridge`, and
 * runs the exact same RIGMESH-HS-V2 + AEAD + RMX1 protocol via [NetworkTunnelClient.connectStreams].
 */
object BluetoothRfcommTransport {
    val RIGMESH_SPP_UUID: UUID = UUID.fromString("7a4b9c10-5e2d-4c8a-9b3f-1d6e8f0a2c41")

    private val macRegex = Regex("^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
    private val uuidRegex = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

    fun normalizeMac(raw: String): String? {
        val trimmed = raw.trim()
        if (!macRegex.matches(trimmed)) {
            return null
        }
        return trimmed.replace('-', ':').uppercase()
    }

    fun redactMac(raw: String): String {
        if (normalizeMac(raw) != null) {
            return "[REDACTED_MAC]"
        }
        return PrivacySanitizer.sanitizeString(raw)
    }

    fun isValidUuid(raw: String): Boolean = uuidRegex.matches(raw.trim())

    fun hasConnectPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return true
        }
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.BLUETOOTH_CONNECT,
        ) == PackageManager.PERMISSION_GRANTED
    }

    fun isBluetoothPanActive(context: Context): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        val active = cm.activeNetwork
        if (active != null) {
            val caps = try {
                cm.getNetworkCapabilities(active)
            } catch (_: SecurityException) {
                null
            }
            if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) == true) {
                return true
            }
        }
        @Suppress("DEPRECATION")
        val allNetworks = try {
            cm.allNetworks ?: emptyArray()
        } catch (_: SecurityException) {
            emptyArray()
        }
        return allNetworks.any { net ->
            val caps = try {
                cm.getNetworkCapabilities(net)
            } catch (_: SecurityException) {
                null
            }
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) == true
        }
    }

    @SuppressLint("MissingPermission")
    fun listPairedPeers(context: Context): List<PairedBluetoothPeer> {
        if (!hasConnectPermission(context)) {
            return emptyList()
        }
        val adapter = bluetoothAdapter(context) ?: return emptyList()
        if (!adapter.isEnabled) {
            return emptyList()
        }
        val bonded = try {
            adapter.bondedDevices
        } catch (_: SecurityException) {
            return emptyList()
        } ?: return emptyList()

        val peers = mutableListOf<PairedBluetoothPeer>()
        for (device in bonded) {
            val mac = normalizeMac(device.address ?: continue) ?: continue
            val rawName = try {
                device.name
            } catch (_: SecurityException) {
                null
            }?.trim().orEmpty()
            val safeName = PrivacySanitizer.sanitizeString(rawName).ifEmpty { "Bluetooth Device" }
            peers.add(PairedBluetoothPeer(displayName = safeName, address = mac))
        }
        return peers.sortedBy { it.displayName.lowercase() }
    }

    @SuppressLint("MissingPermission")
    fun connectRfcomm(context: Context, address: String): BluetoothSocket {
        if (!hasConnectPermission(context)) {
            throw SecurityException("BLUETOOTH_CONNECT permission is required for Bluetooth RFCOMM.")
        }
        val normalizedMac = normalizeMac(address)
            ?: throw IllegalArgumentException("Invalid Bluetooth device address.")
        val adapter = bluetoothAdapter(context)
            ?: throw IOException("Bluetooth adapter is not available on this device.")
        if (!adapter.isEnabled) {
            throw IOException("Bluetooth adapter is disabled.")
        }

        val device = adapter.getRemoteDevice(normalizedMac)
        val socket = device.createRfcommSocketToServiceRecord(RIGMESH_SPP_UUID)
        try {
            socket.connect()
            return socket
        } catch (t: Throwable) {
            runCatching { socket.close() }
            if (t is IOException) throw t
            if (t is SecurityException) throw t
            throw IOException(
                "Bluetooth RFCOMM connect failed: ${PrivacySanitizer.sanitizeString(t.message ?: "error")}",
                t,
            )
        }
    }

    fun connectTunnel(
        context: Context,
        address: String,
        identity: DeviceIdentity,
        trustStore: TrustStore,
        profile: TrafficProfile = TrafficProfile.Bluetooth,
    ): NetworkTunnelClient {
        val btSocket = connectRfcomm(context, address)
        val client = NetworkTunnelClient(identity, trustStore, profile = profile)
        try {
            val cfg = TrafficProfileConfig.forProfile(profile)
            val ciphers = cfg.preferredCiphers
                .filter { SecureSession.isCipherAvailable(it) }
                .ifEmpty { SecureSession.supportedCipherSuites() }
            client.connectStreams(
                inStream = btSocket.inputStream,
                outStream = btSocket.outputStream,
                transportCloseable = btSocket,
                preferredCiphers = ciphers,
                paddingBucketBytes = cfg.paddingBucketBytes,
            )
            return client
        } catch (t: Throwable) {
            runCatching { client.close() }
            runCatching { btSocket.close() }
            throw t
        }
    }

    private fun bluetoothAdapter(context: Context): BluetoothAdapter? {
        val mgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        return mgr?.adapter
    }
}
