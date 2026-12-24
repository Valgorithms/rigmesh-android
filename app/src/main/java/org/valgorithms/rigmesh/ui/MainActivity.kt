package org.valgorithms.rigmesh.ui

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.MotionEvent
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.switchmaterial.SwitchMaterial
import com.google.android.material.textfield.TextInputEditText
import org.json.JSONObject
import org.valgorithms.rigmesh.R
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient
import org.valgorithms.rigmesh.peripherals.TouchGamepadMapper
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.security.PairingManager
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.service.RigmeshNodeService
import org.valgorithms.rigmesh.stream.StreamReceiverClient
import org.valgorithms.rigmesh.updater.ApkReleaseInfo
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient
import org.valgorithms.rigmesh.wan.WanInviteClient
import java.io.File
import kotlin.math.roundToInt

class MainActivity : AppCompatActivity() {
    private var activeUdpClient: AndroidUdpTransportClient? = null
    private var activePeripheralClient: PeripheralRemoteClient? = null
    private var activeStreamClient: StreamReceiverClient? = null
    private var activeStreamSessionId: String? = null
    private val inputMapper = TouchGamepadMapper()

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val tvHardware = findViewById<TextView>(R.id.tvHardwareStatus)
        val tvPool = findViewById<TextView>(R.id.tvPoolStatus)
        val tvStream = findViewById<TextView>(R.id.tvStreamStatus)
        val tvUpdate = findViewById<TextView>(R.id.tvUpdateStatus)
        val btnCopyOffer = findViewById<Button>(R.id.btnCopyOffer)
        val swWorker = findViewById<SwitchMaterial>(R.id.swShareWorker)
        val etHost = findViewById<TextInputEditText>(R.id.etHostAddress)
        val etInvite = findViewById<TextInputEditText>(R.id.etInviteCode)
        val btnOffload = findViewById<Button>(R.id.btnOffloadTest)
        val btnRedeemInvite = findViewById<Button>(R.id.btnRedeemInvite)
        val btnConnectStream = findViewById<Button>(R.id.btnConnectStream)
        val btnPanicRelease = findViewById<Button>(R.id.btnPanicRelease)
        val viewTouchpad = findViewById<TextView>(R.id.viewTouchpad)
        val btnUpdate = findViewById<Button>(R.id.btnCheckUpdate)

        val installedVersion = try {
            packageManager.getPackageInfo(packageName, 0).versionName ?: "0.2.0"
        } catch (_: Exception) {
            "0.2.0"
        }
        tvUpdate.text = "Installed version: $installedVersion"

        val store = PersistentNodeStore(filesDir)
        val identity = store.loadOrCreateIdentity()

        val snapshot = AndroidHardwareDiscovery.snapshotFromContext(this)
        val inventory = AndroidHardwareDiscovery.discoverFromSnapshot(snapshot)
        val policy = MobileSharePolicy(listenerEnabled = false)
        val verdict = policy.evaluateSharing(
            batteryPercent = snapshot.batteryPercent,
            isCharging = snapshot.isCharging,
            thermalStatus = snapshot.thermalStatus,
            onWifi = true,
        )
        tvHardware.text = "ID: ${identity.peerId.take(14)} | Devices: ${inventory.getInt("device_count")} | Battery: ${snapshot.batteryPercent}% | ${verdict.reason}"

        btnCopyOffer.setOnClickListener {
            val offer = PairingManager.createPairingOffer(
                identity = identity,
                label = "android-phone",
                scopes = setOf("observe", "compute", "stream_view", "input_pointer", "input_gamepad"),
            )
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Rigmesh Pairing Offer", offer.toString()))
            tvHardware.text = "Copied pairing offer (${identity.peerId.take(14)}) to clipboard."
        }

        swWorker.setOnCheckedChangeListener { _, isChecked ->
            val intent = Intent(this, RigmeshNodeService::class.java).apply {
                action = if (isChecked) RigmeshNodeService.ACTION_START else RigmeshNodeService.ACTION_STOP
            }
            startService(intent)
            tvHardware.text = if (isChecked) {
                if (store.loadTrustStore().allPeers().isNotEmpty()) {
                    "Worker listener started on port 45120 for paired peers. Guardrails active."
                } else {
                    "Worker listener requested (loopback until paired). Guardrail checks active."
                }
            } else {
                "Worker listener stopped."
            }
        }

        btnRedeemInvite.setOnClickListener {
            val raw = etInvite.text?.toString()?.trim().orEmpty()
            if (raw.isEmpty()) {
                tvStream.text = "Paste a pairing offer JSON, WAN invite JSON bundle, or code first."
                return@setOnClickListener
            }
            try {
                if (raw.startsWith("{")) {
                    val obj = JSONObject(raw)
                    if (obj.has("peer_id") && obj.has("public_key_b64")) {
                        val currentTrust = store.loadTrustStore()
                        val peer = PairingManager.parseAndTrustPeer(raw, currentTrust)
                        store.saveTrustStore(currentTrust)
                        val endpoint = obj.optString("endpoint", "").trim()
                        if (endpoint.isNotEmpty()) {
                            etHost.setText(endpoint)
                        }
                        val msg = "Paired with ${peer.label} (${peer.peerId.take(14)})"
                        tvStream.text = msg
                        tvPool.text = msg
                    } else {
                        val bundle = WanInviteClient.parseInviteBundle(raw)
                        val currentTrust = store.loadTrustStore()
                        val peer = WanInviteClient.trustHostFromInvite(bundle, currentTrust)
                        store.saveTrustStore(currentTrust)
                        if (!bundle.endpoint.isNullOrBlank()) {
                            etHost.setText(bundle.endpoint)
                        }
                        tvStream.text = "Imported WAN invite for ${peer.peerId.take(14)} (max ${bundle.maxBitrateKbps} kbps)."
                        tvPool.text = "Paired with ${peer.label} (${peer.peerId.take(14)})"
                    }
                } else if (WanInviteClient.isValidInviteCode(raw)) {
                    tvStream.text = "Invite code format valid. Provide the host JSON bundle with endpoint and Ed25519 key to pair."
                } else {
                    tvStream.text = "Invalid invite format (expected XXXX-XXXX-XXXX-XXXX or JSON bundle)."
                }
            } catch (e: Exception) {
                tvStream.text = "Invite rejected: ${e.message ?: "invalid"}"
            }
        }

        btnConnectStream.setOnClickListener {
            val target = etHost.text?.toString()?.trim().orEmpty()
            if (target.isEmpty() || !target.contains(':')) {
                tvStream.text = "Enter a paired host:port before connecting."
                return@setOnClickListener
            }
            val currentTrust = store.loadTrustStore()
            if (currentTrust.allPeers().isEmpty()) {
                tvStream.text = "Import a WAN invite or pair before connecting."
                return@setOnClickListener
            }
            val host = target.substringBeforeLast(':')
            val port = target.substringAfterLast(':').toIntOrNull()
            if (port == null || port !in 1..65535) {
                tvStream.text = "Invalid port in $target."
                return@setOnClickListener
            }
            tvStream.text = "Connecting encrypted UDP stream & input..."
            Thread {
                val msg = try {
                    disconnectRemoteSession()
                    val udp = AndroidUdpTransportClient(host, port, identity, currentTrust)
                    val rttMs = udp.probeRttMs()
                    udp.connect()
                    val stream = StreamReceiverClient(udpClient = udp)
                    val peripherals = PeripheralRemoteClient(udpClient = udp)
                    val session = stream.openSession("desktop")
                    val sessionId = session.optString("session_id", "")
                    peripherals.acquireLease(listOf("input_pointer", "input_gamepad"))
                    activeUdpClient = udp
                    activeStreamClient = stream
                    activePeripheralClient = peripherals
                    activeStreamSessionId = sessionId.takeIf { it.isNotEmpty() }
                    runOnUiThread {
                        viewTouchpad.text = "Remote Touchpad ACTIVE (drag to move pointer)"
                    }
                    "Connected (UDP RTT ${"%.1f".format(rttMs)} ms, session=${sessionId.take(10)})"
                } catch (e: Exception) {
                    "Stream connect failed: ${e.message ?: "error"}"
                }
                runOnUiThread { tvStream.text = msg }
            }.start()
        }

        var lastX = 0f
        var lastY = 0f
        viewTouchpad.setOnTouchListener { _, ev ->
            val peripherals = activePeripheralClient ?: return@setOnTouchListener false
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    lastX = ev.x
                    lastY = ev.y
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    val dx = (ev.x - lastX).roundToInt()
                    val dy = (ev.y - lastY).roundToInt()
                    lastX = ev.x
                    lastY = ev.y
                    if (dx != 0 || dy != 0) {
                        val hid = inputMapper.pointerMoveRel(dx, dy)
                        Thread {
                            try {
                                peripherals.sendEvent(hid, preferDatagram = true)
                            } catch (_: Exception) {
                            }
                        }.start()
                    }
                    true
                }
                else -> false
            }
        }

        btnPanicRelease.setOnClickListener {
            tvStream.text = "Sending release-all and closing remote session..."
            viewTouchpad.text = "Remote Touchpad (inactive until connected)"
            Thread {
                disconnectRemoteSession()
                runOnUiThread {
                    tvStream.text = "Disconnected and sent release-all."
                }
            }.start()
        }

        btnOffload.setOnClickListener {
            val target = etHost.text?.toString()?.trim().orEmpty()
            if (target.isEmpty() || !target.contains(':')) {
                tvPool.text = "Enter a paired host:port first to query the unified virtual GPU pool."
                return@setOnClickListener
            }
            val currentTrust = store.loadTrustStore()
            if (currentTrust.allPeers().isEmpty()) {
                tvPool.text = "Pairing required before connecting to $target (no trusted peers stored yet)."
                return@setOnClickListener
            }
            val host = target.substringBeforeLast(':')
            val port = target.substringAfterLast(':').toIntOrNull()
            if (port == null || port !in 1..65535) {
                tvPool.text = "Invalid port in $target."
                return@setOnClickListener
            }
            tvPool.text = "Querying virtual GPU pool..."
            Thread {
                val msg = try {
                    val client = AndroidPoolClient(identity, currentTrust)
                    val reply = client.request(host, port, "pool_status")
                    if (reply.header.optBoolean("ok", false)) {
                        val pool = reply.header.optJSONObject("pool")
                        val name = pool?.optString("display_name", "Virtual Pool") ?: "Virtual Pool"
                        val active = pool?.optString("active_backend_key", "unknown") ?: "unknown"
                        "Connected: $name (active=$active)"
                    } else {
                        "Pool query rejected: ${reply.header.optString("error", "unknown")}"
                    }
                } catch (e: Exception) {
                    "Pool query failed: ${e.message ?: "offline"}"
                }
                runOnUiThread { tvPool.text = msg }
            }.start()
        }

        btnUpdate.setOnClickListener {
            checkForUpdates(installedVersion, tvUpdate, silentIfUpToDate = false)
        }

        checkForUpdates(installedVersion, tvUpdate, silentIfUpToDate = true)
    }

    private fun checkForUpdates(installedVersion: String, tvUpdate: TextView, silentIfUpToDate: Boolean) {
        if (!silentIfUpToDate) {
            tvUpdate.text = "Checking GitHub Releases..."
        }
        Thread {
            val check = try {
                GitHubApkUpdater.checkLatest(installedVersion)
            } catch (e: Exception) {
                if (!silentIfUpToDate) {
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            tvUpdate.text = "Update check unavailable: ${e.message ?: "offline"}"
                        }
                    }
                }
                return@Thread
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) {
                    return@runOnUiThread
                }
                val rel = check.release
                val hasInstallableAsset = check.updateAvailable
                    && rel != null
                    && !rel.apkName.isNullOrBlank()
                    && !rel.apkName.contains("-unsigned", ignoreCase = true)
                    && !rel.apkUrl.isNullOrBlank()
                    && !rel.sha256.isNullOrBlank()
                if (hasInstallableAsset && rel != null) {
                    tvUpdate.text = check.message
                    promptInstallUpdate(rel, tvUpdate)
                } else if (!silentIfUpToDate) {
                    tvUpdate.text = if (check.updateAvailable && rel?.apkName.isNullOrBlank()) {
                        "Update ${check.latestVersion} found, but no signed installable APK is published yet."
                    } else {
                        check.message
                    }
                }
            }
        }.start()
    }

    private fun disconnectRemoteSession() {
        val peripherals = activePeripheralClient
        val stream = activeStreamClient
        val sessionId = activeStreamSessionId
        val udp = activeUdpClient
        activePeripheralClient = null
        activeStreamClient = null
        activeStreamSessionId = null
        activeUdpClient = null
        try {
            peripherals?.releaseAll()
        } catch (_: Exception) {
        }
        try {
            if (sessionId != null) stream?.closeSession(sessionId)
        } catch (_: Exception) {
        }
        try {
            udp?.close()
        } catch (_: Exception) {
        }
    }

    override fun onDestroy() {
        disconnectRemoteSession()
        super.onDestroy()
    }

    private fun promptInstallUpdate(release: ApkReleaseInfo, tvUpdate: TextView) {
        AlertDialog.Builder(this)
            .setTitle("Update ${release.tagName} available")
            .setMessage("Download ${release.apkName}, verify SHA-256 checksum, and open the Android installer?")
            .setPositiveButton("Download & Verify") { _, _ ->
                tvUpdate.text = "Downloading ${release.tagName}..."
                Thread {
                    val outcome = try {
                        val outDir = File(cacheDir, "updates")
                        val verified = GitHubApkUpdater.downloadAndVerifyApk(release, outDir)
                        runOnUiThread {
                            tvUpdate.text = "Verified ${verified.name}. Launching installer..."
                            startActivity(GitHubApkUpdater.createInstallIntent(this, verified))
                        }
                        null
                    } catch (e: Exception) {
                        "Update failed: ${e.message ?: "error"}"
                    }
                    if (outcome != null) {
                        runOnUiThread { tvUpdate.text = outcome }
                    }
                }.start()
            }
            .setNegativeButton("Later", null)
            .show()
    }
}
