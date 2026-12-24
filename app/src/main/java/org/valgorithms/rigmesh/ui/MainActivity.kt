package org.valgorithms.rigmesh.ui

import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.switchmaterial.SwitchMaterial
import com.google.android.material.textfield.TextInputEditText
import org.valgorithms.rigmesh.R
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.service.RigmeshNodeService
import org.valgorithms.rigmesh.updater.GitHubApkUpdater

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

        val snapshot = AndroidHardwareDiscovery.snapshotFromContext(this)
        val inventory = AndroidHardwareDiscovery.discoverFromSnapshot(snapshot)
        val policy = MobileSharePolicy(listenerEnabled = false)
        val verdict = policy.evaluateSharing(
            batteryPercent = snapshot.batteryPercent,
            isCharging = snapshot.isCharging,
            thermalStatus = snapshot.thermalStatus,
            onWifi = true,
        )
        tvHardware.text = "Devices: ${inventory.getInt("device_count")} | Battery: ${snapshot.batteryPercent}% | Guardrail: ${verdict.reason}"

        swWorker.setOnCheckedChangeListener { _, isChecked ->
            val intent = Intent(this, RigmeshNodeService::class.java).apply {
                action = if (isChecked) RigmeshNodeService.ACTION_START else RigmeshNodeService.ACTION_STOP
            }
            if (isChecked) {
                startService(intent)
                tvHardware.text = "Worker listener requested (loopback until paired). Guardrail checks active."
            } else {
                startService(intent)
                tvHardware.text = "Worker listener stopped."
            }
        }

        btnOffload.setOnClickListener {
            val target = etHost.text?.toString()?.trim().orEmpty()
            tvPool.text = if (target.isEmpty()) {
                "Enter a paired host:port first to query the unified virtual GPU pool."
            } else {
                "Pairing required before connecting to $target."
            }
        }

        btnUpdate.setOnClickListener {
            tvUpdate.text = "Checking GitHub Releases..."
            Thread {
                val installed = packageManager.getPackageInfo(packageName, 0).versionName ?: "0.1.0"
                val result = try {
                    GitHubApkUpdater.checkLatest(installed).message
                } catch (e: Exception) {
                    "Update check unavailable: ${e.message ?: "offline"}"
                }
                runOnUiThread {
                    tvUpdate.text = result
                }
            }.start()
        }
    }
}
