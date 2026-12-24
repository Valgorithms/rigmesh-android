package org.valgorithms.rigmesh.ui

import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.switchmaterial.SwitchMaterial
import com.google.android.material.textfield.TextInputEditText
import org.valgorithms.rigmesh.R
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.service.RigmeshNodeService
import org.valgorithms.rigmesh.updater.ApkReleaseInfo
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import java.io.File

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val tvHardware = findViewById<TextView>(R.id.tvHardwareStatus)
        val tvPool = findViewById<TextView>(R.id.tvPoolStatus)
        val tvUpdate = findViewById<TextView>(R.id.tvUpdateStatus)
        val swWorker = findViewById<SwitchMaterial>(R.id.swShareWorker)
        val etHost = findViewById<TextInputEditText>(R.id.etHostAddress)
        val btnOffload = findViewById<Button>(R.id.btnOffloadTest)
        val btnUpdate = findViewById<Button>(R.id.btnCheckUpdate)

        val store = PersistentNodeStore(filesDir)
        val identity = store.loadOrCreateIdentity()
        val trustStore = store.loadTrustStore()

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

        swWorker.setOnCheckedChangeListener { _, isChecked ->
            val intent = Intent(this, RigmeshNodeService::class.java).apply {
                action = if (isChecked) RigmeshNodeService.ACTION_START else RigmeshNodeService.ACTION_STOP
            }
            startService(intent)
            tvHardware.text = if (isChecked) {
                "Worker listener requested (loopback until paired). Guardrail checks active."
            } else {
                "Worker listener stopped."
            }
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
            tvUpdate.text = "Checking GitHub Releases..."
            Thread {
                val installed = packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"
                val check = try {
                    GitHubApkUpdater.checkLatest(installed)
                } catch (e: Exception) {
                    runOnUiThread {
                        tvUpdate.text = "Update check unavailable: ${e.message ?: "offline"}"
                    }
                    return@Thread
                }
                runOnUiThread {
                    tvUpdate.text = check.message
                    val rel = check.release
                    if (check.updateAvailable && rel != null && !rel.apkUrl.isNullOrBlank() && !rel.sha256.isNullOrBlank()) {
                        promptInstallUpdate(rel, tvUpdate)
                    }
                }
            }.start()
        }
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
