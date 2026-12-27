package org.valgorithms.rigmesh.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.media.MediaFormat
import android.media.projection.MediaProjectionManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.view.GestureDetector
import android.view.Gravity
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.switchmaterial.SwitchMaterial
import com.google.android.material.textfield.TextInputEditText
import org.json.JSONObject
import org.valgorithms.rigmesh.R
import org.valgorithms.rigmesh.bsm.BsmAction
import org.valgorithms.rigmesh.bsm.BsmOperatorClient
import org.valgorithms.rigmesh.bsm.BsmPanelSnapshot
import org.valgorithms.rigmesh.bsm.BsmRegionState
import org.valgorithms.rigmesh.hardware.AndroidHardwareDiscovery
import org.valgorithms.rigmesh.network.BluetoothRfcommTransport
import org.valgorithms.rigmesh.network.LanForwardTarget
import org.valgorithms.rigmesh.network.LocalSocks5Server
import org.valgorithms.rigmesh.network.LocalTcpForwardServer
import org.valgorithms.rigmesh.network.NetworkPathKind
import org.valgorithms.rigmesh.network.NetworkRouteKind
import org.valgorithms.rigmesh.network.NetworkTunnelClient
import org.valgorithms.rigmesh.network.PairedBluetoothPeer
import org.valgorithms.rigmesh.network.Socks5Codec
import org.valgorithms.rigmesh.network.TrafficProfile
import org.valgorithms.rigmesh.network.VpnPacketCodec
import org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient
import org.valgorithms.rigmesh.peripherals.TouchGamepadMapper
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.AiAutonomyTier
import org.valgorithms.rigmesh.security.AndroidAppPrefs
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.DiscoveryPolicy
import org.valgorithms.rigmesh.security.PairingManager
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.service.HostNodeStatus
import org.valgorithms.rigmesh.service.RigmeshHostStreamService
import org.valgorithms.rigmesh.service.RigmeshInputAccessibilityService
import org.valgorithms.rigmesh.service.RigmeshNodeService
import org.valgorithms.rigmesh.service.RigmeshVpnService
import org.valgorithms.rigmesh.stream.AnnexBParser
import org.valgorithms.rigmesh.stream.EncodedMediaFrame
import org.valgorithms.rigmesh.stream.FrameReassembler
import org.valgorithms.rigmesh.stream.HardwareVideoDecoder
import org.valgorithms.rigmesh.stream.ImaAdpcmAudioPlayer
import org.valgorithms.rigmesh.stream.MediaTrack
import org.valgorithms.rigmesh.stream.ReceiverFeedbackStats
import org.valgorithms.rigmesh.stream.RollingFeedbackTracker
import org.valgorithms.rigmesh.stream.StreamReceiverClient
import org.valgorithms.rigmesh.stream.TouchGestureClassifier
import org.valgorithms.rigmesh.stream.TouchTapAction
import org.valgorithms.rigmesh.stream.VideoScaleMode
import org.valgorithms.rigmesh.stream.VideoViewportLayout
import org.valgorithms.rigmesh.stream.VideoViewportZoomState
import org.valgorithms.rigmesh.updater.ApkReleaseInfo
import org.valgorithms.rigmesh.wan.AutoReconnectBackoff
import org.valgorithms.rigmesh.updater.AutoUpdateCoordinator
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient
import org.valgorithms.rigmesh.wan.DiscoveredLanPeer
import org.valgorithms.rigmesh.wan.LanPairingClient
import org.valgorithms.rigmesh.wan.LanPairingCrypto
import org.valgorithms.rigmesh.wan.WanInviteClient
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.hypot

class MainActivity : AppCompatActivity() {
    private val decoderLock = Any()
    @Volatile private var activeUdpClient: AndroidUdpTransportClient? = null
    @Volatile private var activeUdpEndpoint: String? = null
    @Volatile private var activeProxyTunnelClient: NetworkTunnelClient? = null
    @Volatile private var activeSocksServer: LocalSocks5Server? = null
    private val lanForwardLock = Any()
    private val lanForwardGeneration = AtomicLong(0L)
    @Volatile private var activeLanForwardTunnelClient: NetworkTunnelClient? = null
    @Volatile private var activeLanForwardServer: LocalTcpForwardServer? = null
    @Volatile private var pendingVpnStart: Triple<String, Int, Boolean>? = null
    private val vpnStatusHistory = ArrayDeque<String>()
    @Volatile private var activePeripheralClient: PeripheralRemoteClient? = null
    @Volatile private var activeStreamClient: StreamReceiverClient? = null
    @Volatile private var activeFeedbackTracker: RollingFeedbackTracker? = null
    @Volatile private var activeStreamSessionId: String? = null
    @Volatile private var activeSurface: Surface? = null
    @Volatile private var videoDecoder: HardwareVideoDecoder? = null
    @Volatile private var audioPlayer: ImaAdpcmAudioPlayer? = null
    @Volatile private var activeVideoMime: String = MediaFormat.MIMETYPE_VIDEO_AVC
    @Volatile private var lastKeyframeFrame: EncodedMediaFrame? = null
    @Volatile private var videoWidth: Int = 1280
    @Volatile private var videoHeight: Int = 720
    @Volatile private var hostHidLive: Boolean = false
    @Volatile private var hostHidDriver: String = ""
    @Volatile private var lastUpdateCheckMs: Long = 0L
    @Volatile private var pendingVerifiedApk: Pair<String, File>? = null
    @Volatile private var lastLaunchedUpdateTag: String? = null
    @Volatile private var installedVersionName: String = "0.2.0"
    private val updateCheckInFlight = AtomicBoolean(false)
    private var updatePollFuture: ScheduledFuture<*>? = null
    private var isFullscreen: Boolean = false
    private var fullscreenLandscape: Boolean = true
    private var hudVisible: Boolean = true
    private var videoScaleMode: VideoScaleMode = VideoScaleMode.FIT
    private var originalCutoutMode: Int = 0
    private var feedbackFuture: ScheduledFuture<*>? = null
    private val sentHidEvents = AtomicLong(0L)
    private val decodedVideoFrames = AtomicLong(0L)
    private val lastInstantIdrNs = AtomicLong(0L)
    private val pendingTouchDx = AtomicInteger(0)
    private val pendingTouchDy = AtomicInteger(0)
    private val touchFlushQueued = AtomicBoolean(false)
    private val hidSendExecutor = Executors.newSingleThreadExecutor()
    private val feedbackExecutor = Executors.newSingleThreadScheduledExecutor()
    private val inputMapper = TouchGamepadMapper()
    private val videoZoomState = VideoViewportZoomState()

    private lateinit var mainScrollView: ScrollView
    private lateinit var inlineVideoSlot: FrameLayout
    private lateinit var videoViewportFrame: FrameLayout
    private lateinit var surfaceStreamVideo: SurfaceView
    private lateinit var tvVideoStats: TextView
    private lateinit var btnResetZoom: Button
    private lateinit var fullscreenOverlay: FrameLayout
    private lateinit var fullscreenVideoSlot: FrameLayout
    private lateinit var fullscreenHudBar: HorizontalScrollView
    private lateinit var btnShowHud: Button
    private lateinit var btnScaleFullscreen: Button
    private lateinit var tvPhoneHostStatus: TextView
    private lateinit var btnTogglePhoneShare: Button
    private lateinit var tvLanPairStatusView: TextView
    private lateinit var btnHostPairingPin: Button
    private lateinit var tvHostPairingPin: TextView
    private lateinit var tvPoolView: TextView
    private lateinit var btnSwitchHostView: Button
    private lateinit var etHostView: TextInputEditText
    private lateinit var tvHardwareView: TextView
    private lateinit var swWorkerView: SwitchMaterial
    private var pairingUiTickFuture: ScheduledFuture<*>? = null
    private lateinit var tvNetStatus: TextView
    private lateinit var btnToggleSocksProxy: Button
    private lateinit var btnToggleVpn: Button
    private lateinit var etLanForwardTarget: TextInputEditText
    private lateinit var btnLanForwardCheck: Button
    private lateinit var btnToggleLanForward: Button
    private lateinit var btnBluetoothTest: Button
    private lateinit var tvBsmStatus: TextView
    private lateinit var tvBsmHeadroom: TextView
    private lateinit var btnBsmRefresh: Button
    private lateinit var btnBsmStreamView: Button
    private lateinit var bsmRegionsContainer: LinearLayout
    private lateinit var btnBsmEstop: Button
    private lateinit var nodeStore: PersistentNodeStore
    private lateinit var tvUpdateView: TextView
    private lateinit var swAutoUpdateView: SwitchMaterial
    private lateinit var tvDiscoveryRuleValue: TextView
    private lateinit var btnDiscoveryRule: Button
    private lateinit var swAutoRefreshLan: SwitchMaterial
    private lateinit var swAutoReconnect: SwitchMaterial
    private lateinit var btnSelectReconnectTarget: Button
    private lateinit var swUnattendedControl: SwitchMaterial
    private lateinit var swStartHostOnBoot: SwitchMaterial
    private lateinit var swKeepScreenAwake: SwitchMaterial
    private lateinit var tvAutomationStatus: TextView
    private lateinit var tvAiAutonomyValue: TextView
    private lateinit var btnAiAutonomyTier: Button
    private lateinit var swAgentUiTree: SwitchMaterial
    private lateinit var swAgentClipboard: SwitchMaterial
    private lateinit var btnAgentEstop: Button
    private lateinit var tvAgentControlStatus: TextView
    private val mainHandler = Handler(Looper.getMainLooper())
    private val autoReconnectBackoff = AutoReconnectBackoff()
    @Volatile private var manualDisconnect: Boolean = false
    @Volatile private var autoReconnectRunnable: Runnable? = null
    private var restoringAutomationUi: Boolean = false

    private val backPressedCallback = object : OnBackPressedCallback(false) {
        override fun handleOnBackPressed() {
            exitFullscreen()
        }
    }

    private val mediaProjectionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK && result.data != null) {
            val intent = Intent(this, RigmeshHostStreamService::class.java).apply {
                action = RigmeshHostStreamService.ACTION_START
                putExtra(RigmeshHostStreamService.EXTRA_RESULT_CODE, result.resultCode)
                putExtra(RigmeshHostStreamService.EXTRA_RESULT_DATA, result.data)
            }
            ContextCompat.startForegroundService(this, intent)
            refreshPhoneHostUi("Starting encrypted phone screen host...")
        } else {
            Toast.makeText(this, "Screen sharing permission canceled.", Toast.LENGTH_SHORT).show()
            refreshPhoneHostUi(null)
        }
    }

    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val pending = pendingVpnStart
        pendingVpnStart = null
        if (result.resultCode == Activity.RESULT_OK && pending != null) {
            startRigmeshVpnService(pending.first, pending.second, pending.third)
        } else {
            Toast.makeText(this, "VPN permission canceled.", Toast.LENGTH_SHORT).show()
            refreshNetworkUi("VPN permission canceled.")
        }
    }

    private val bluetoothConnectPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            startBluetoothTransportTestFlow()
        } else {
            val panState = if (BluetoothRfcommTransport.isBluetoothPanActive(this)) {
                "active (${NetworkPathKind.BluetoothPan.wireName})"
            } else {
                "inactive"
            }
            val msg = "BT-PAN: $panState | BLUETOOTH_CONNECT permission denied (RFCOMM requires permission on Android 12+)."
            if (::tvNetStatus.isInitialized) {
                tvNetStatus.text = msg
            }
            Toast.makeText(this, "Bluetooth connect permission denied.", Toast.LENGTH_SHORT).show()
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        onBackPressedDispatcher.addCallback(this, backPressedCallback)

        val tvLanPairStatus = findViewById<TextView>(R.id.tvLanPairStatus)
        tvLanPairStatusView = tvLanPairStatus
        val btnScanLan = findViewById<Button>(R.id.btnScanLan)
        btnHostPairingPin = findViewById(R.id.btnHostPairingPin)
        tvHostPairingPin = findViewById(R.id.tvHostPairingPin)
        val btnSwitchHost = findViewById<Button>(R.id.btnSwitchHost)
        btnSwitchHostView = btnSwitchHost
        val tvHardware = findViewById<TextView>(R.id.tvHardwareStatus)
        tvHardwareView = tvHardware
        val tvPool = findViewById<TextView>(R.id.tvPoolStatus)
        tvPoolView = tvPool
        val tvStream = findViewById<TextView>(R.id.tvStreamStatus)
        val tvUpdate = findViewById<TextView>(R.id.tvUpdateStatus)
        tvUpdateView = tvUpdate
        swAutoUpdateView = findViewById(R.id.swAutoUpdate)
        val btnCopyOffer = findViewById<Button>(R.id.btnCopyOffer)
        val swWorker = findViewById<SwitchMaterial>(R.id.swShareWorker)
        swWorkerView = swWorker
        val etHost = findViewById<TextInputEditText>(R.id.etHostAddress)
        etHostView = etHost
        val etInvite = findViewById<TextInputEditText>(R.id.etInviteCode)
        val btnOffload = findViewById<Button>(R.id.btnOffloadTest)
        tvNetStatus = findViewById(R.id.tvNetStatus)
        val etNetworkPort = findViewById<TextInputEditText>(R.id.etNetworkPort)
        val swNetworkTls = findViewById<SwitchMaterial>(R.id.swNetworkTls)
        val btnNetSelfTest = findViewById<Button>(R.id.btnNetSelfTest)
        btnToggleSocksProxy = findViewById(R.id.btnToggleSocksProxy)
        btnToggleVpn = findViewById(R.id.btnToggleVpn)
        etLanForwardTarget = findViewById(R.id.etLanForwardTarget)
        btnLanForwardCheck = findViewById(R.id.btnLanForwardCheck)
        btnToggleLanForward = findViewById(R.id.btnToggleLanForward)
        btnBluetoothTest = findViewById(R.id.btnBluetoothTest)
        val btnRedeemInvite = findViewById<Button>(R.id.btnRedeemInvite)
        val btnConnectStream = findViewById<Button>(R.id.btnConnectStream)
        mainScrollView = findViewById(R.id.mainScrollView)
        inlineVideoSlot = findViewById(R.id.inlineVideoSlot)
        videoViewportFrame = findViewById(R.id.videoViewportFrame)
        surfaceStreamVideo = findViewById(R.id.surfaceStreamVideo)
        tvVideoStats = findViewById(R.id.tvVideoStats)
        btnResetZoom = findViewById(R.id.btnResetZoom)
        btnResetZoom.setOnClickListener {
            videoZoomState.reset()
            applyVideoZoomTransform()
        }
        val btnFullscreen = findViewById<Button>(R.id.btnFullscreen)
        fullscreenOverlay = findViewById(R.id.fullscreenOverlay)
        fullscreenVideoSlot = findViewById(R.id.fullscreenVideoSlot)
        val fullscreenHudWrapper = findViewById<FrameLayout>(R.id.fullscreenHudWrapper)
        fullscreenHudBar = findViewById(R.id.fullscreenHudBar)
        btnShowHud = findViewById(R.id.btnShowHud)
        val btnFsMouseLeft = findViewById<Button>(R.id.btnFsMouseLeft)
        val btnFsMouseRight = findViewById<Button>(R.id.btnFsMouseRight)
        btnScaleFullscreen = findViewById(R.id.btnScaleFullscreen)
        val btnRotateFullscreen = findViewById<Button>(R.id.btnRotateFullscreen)
        val btnHideHud = findViewById<Button>(R.id.btnHideHud)
        val btnExitFullscreen = findViewById<Button>(R.id.btnExitFullscreen)
        val btnFsDisconnect = findViewById<Button>(R.id.btnFsDisconnect)
        val btnPanicRelease = findViewById<Button>(R.id.btnPanicRelease)
        val viewTouchpad = findViewById<TextView>(R.id.viewTouchpad)
        val btnMouseLeft = findViewById<Button>(R.id.btnMouseLeft)
        val btnMouseRight = findViewById<Button>(R.id.btnMouseRight)
        tvPhoneHostStatus = findViewById(R.id.tvPhoneHostStatus)
        btnTogglePhoneShare = findViewById(R.id.btnTogglePhoneShare)
        tvBsmStatus = findViewById(R.id.tvBsmStatus)
        tvBsmHeadroom = findViewById(R.id.tvBsmHeadroom)
        btnBsmRefresh = findViewById(R.id.btnBsmRefresh)
        btnBsmStreamView = findViewById(R.id.btnBsmStreamView)
        bsmRegionsContainer = findViewById(R.id.bsmRegionsContainer)
        btnBsmEstop = findViewById(R.id.btnBsmEstop)
        val btnEnableAccessibility = findViewById<Button>(R.id.btnEnableAccessibility)
        tvDiscoveryRuleValue = findViewById(R.id.tvDiscoveryRuleValue)
        btnDiscoveryRule = findViewById(R.id.btnDiscoveryRule)
        swAutoRefreshLan = findViewById(R.id.swAutoRefreshLan)
        swAutoReconnect = findViewById(R.id.swAutoReconnect)
        btnSelectReconnectTarget = findViewById(R.id.btnSelectReconnectTarget)
        swUnattendedControl = findViewById(R.id.swUnattendedControl)
        swStartHostOnBoot = findViewById(R.id.swStartHostOnBoot)
        swKeepScreenAwake = findViewById(R.id.swKeepScreenAwake)
        tvAutomationStatus = findViewById(R.id.tvAutomationStatus)
        tvAiAutonomyValue = findViewById(R.id.tvAiAutonomyValue)
        btnAiAutonomyTier = findViewById(R.id.btnAiAutonomyTier)
        swAgentUiTree = findViewById(R.id.swAgentUiTree)
        swAgentClipboard = findViewById(R.id.swAgentClipboard)
        btnAgentEstop = findViewById(R.id.btnAgentEstop)
        tvAgentControlStatus = findViewById(R.id.tvAgentControlStatus)
        val btnUpdate = findViewById<Button>(R.id.btnCheckUpdate)

        val baseScrollPadLeft = mainScrollView.paddingLeft
        val baseScrollPadTop = mainScrollView.paddingTop
        val baseScrollPadRight = mainScrollView.paddingRight
        val baseScrollPadBottom = mainScrollView.paddingBottom
        mainScrollView.clipToPadding = false
        ViewCompat.setOnApplyWindowInsetsListener(mainScrollView) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout(),
            )
            view.setPadding(
                baseScrollPadLeft + bars.left,
                baseScrollPadTop + bars.top,
                baseScrollPadRight + bars.right,
                baseScrollPadBottom + bars.bottom,
            )
            insets
        }
        ViewCompat.requestApplyInsets(mainScrollView)

        val baseHudPadPx = (8 * resources.displayMetrics.density).toInt()
        ViewCompat.setOnApplyWindowInsetsListener(fullscreenHudWrapper) { view, insets ->
            val cutout = insets.getInsets(WindowInsetsCompat.Type.displayCutout())
            view.setPadding(
                baseHudPadPx + cutout.left,
                baseHudPadPx + cutout.top,
                baseHudPadPx + cutout.right,
                baseHudPadPx + cutout.bottom,
            )
            insets
        }
        videoViewportFrame.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            updateVideoSurfaceLayout()
        }

        val installedVersion = try {
            packageManager.getPackageInfo(packageName, 0).versionName ?: "0.2.0"
        } catch (_: Exception) {
            "0.2.0"
        }
        installedVersionName = installedVersion
        tvUpdate.text = "Installed version: $installedVersion"

        val store = PersistentNodeStore(filesDir)
        nodeStore = store
        val initialPrefs = store.loadAppPrefs()
        videoScaleMode = if (initialPrefs.preferredScaleMode == "fill") VideoScaleMode.FILL else VideoScaleMode.FIT
        btnScaleFullscreen.text = if (videoScaleMode == VideoScaleMode.FIT) "Fit" else "Fill"
        swAutoUpdateView.isChecked = store.loadAutoUpdateEnabled()
        val identity = store.loadOrCreateIdentity()

        val snapshot = AndroidHardwareDiscovery.snapshotFromContext(this)
        val inventory = AndroidHardwareDiscovery.discoverFromSnapshot(snapshot)
        val policy = MobileSharePolicy(listenerEnabled = false)
        val verdict = policy.evaluateSharing(
            batteryPercent = snapshot.batteryPercent,
            isCharging = snapshot.isCharging,
            thermalStatus = snapshot.thermalStatus,
            onWifi = snapshot.onWifi,
        )
        tvHardware.text = "ID: ${identity.peerId.take(14)} | Devices: ${inventory.getInt("device_count")} | Battery: ${snapshot.batteryPercent}% | ${verdict.reason}"

        refreshPairedUi(store, tvLanPairStatus, tvPool, btnSwitchHost, etHost, overwriteHostField = false)
        restoringAutomationUi = true
        swWorker.isChecked = initialPrefs.rememberedWorkerEnabled || RigmeshNodeService.isWorkerEnabled
        refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        restoringAutomationUi = false

        RigmeshNodeService.stateListener = { status ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    refreshHostPairingUi(status)
                    refreshAutomationUi(store, status)
                }
            }
        }
        RigmeshNodeService.onPeerPairedListener = { label, endpoint ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    val msg = "Paired with $label via LAN PIN!"
                    refreshPairedUi(store, tvLanPairStatus, tvPool, btnSwitchHost, etHost, overwriteHostField = !endpoint.isNullOrBlank())
                    refreshHostPairingUi(RigmeshNodeService.currentStatus)
                    refreshAutomationUi(store, RigmeshNodeService.currentStatus)
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            }
        }
        refreshHostPairingUi(RigmeshNodeService.currentStatus)

        btnDiscoveryRule.setOnClickListener {
            val policies = arrayOf(DiscoveryPolicy.LAN_ALL, DiscoveryPolicy.PAIRED_ONLY, DiscoveryPolicy.OFF)
            val labels = arrayOf("All LAN devices", "Paired devices only", "Off (PIN window only)")
            val currentIdx = policies.indexOf(store.loadAppPrefs().discoveryPolicy).coerceAtLeast(0)
            AlertDialog.Builder(this)
                .setTitle("LAN Discovery Rule")
                .setSingleChoiceItems(labels, currentIdx) { dialog, which ->
                    val chosen = policies[which]
                    store.updateAppPrefs { it.copy(discoveryPolicy = chosen) }
                    if (RigmeshNodeService.isRunning) {
                        try {
                            startService(Intent(this, RigmeshNodeService::class.java).apply {
                                action = RigmeshNodeService.ACTION_APPLY_PREFS
                            })
                        } catch (_: Exception) {
                        }
                    }
                    refreshAutomationUi(store, RigmeshNodeService.currentStatus)
                    dialog.dismiss()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        swAutoRefreshLan.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(autoRefreshLanEndpoints = isChecked) }
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        swAutoReconnect.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(autoReconnectEnabled = isChecked) }
            if (!isChecked) {
                cancelAutoReconnect()
                autoReconnectBackoff.reset()
            }
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        btnSelectReconnectTarget.setOnClickListener {
            val activePeers = store.loadTrustStore().allPeers().filter { !it.revoked }
            val endpoints = store.loadPeerEndpoints()
            val peerIds = mutableListOf("")
            val labels = mutableListOf("Last connected paired device")
            for (peer in activePeers) {
                peerIds.add(peer.peerId)
                val ep = endpoints[peer.peerId]
                labels.add(if (!ep.isNullOrBlank()) "${peer.label} ($ep)" else "${peer.label} (no endpoint)")
            }
            val currentId = store.loadAppPrefs().autoReconnectPeerId
            val currentIdx = peerIds.indexOf(currentId).coerceAtLeast(0)
            AlertDialog.Builder(this)
                .setTitle("Auto-Reconnect Target")
                .setSingleChoiceItems(labels.toTypedArray(), currentIdx) { dialog, which ->
                    store.updateAppPrefs { it.copy(autoReconnectPeerId = peerIds[which]) }
                    refreshAutomationUi(store, RigmeshNodeService.currentStatus)
                    dialog.dismiss()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        swUnattendedControl.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(unattendedRemoteControl = isChecked) }
            if (isChecked) {
                ContextCompat.startForegroundService(
                    this,
                    Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_SET_UNATTENDED_CONTROL
                        putExtra(RigmeshNodeService.EXTRA_ENABLED, true)
                    },
                )
                if (!RigmeshInputAccessibilityService.isEnabled) {
                    Toast.makeText(
                        this,
                        "Enable Rigmesh in Accessibility Settings so remote touch works without prompts.",
                        Toast.LENGTH_LONG,
                    ).show()
                }
            } else if (RigmeshNodeService.isRunning) {
                try {
                    startService(Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_SET_UNATTENDED_CONTROL
                        putExtra(RigmeshNodeService.EXTRA_ENABLED, false)
                    })
                } catch (_: Exception) {
                }
            }
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        swStartHostOnBoot.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(startHostOnBoot = isChecked) }
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        swKeepScreenAwake.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(keepScreenAwakeWhileHosting = isChecked) }
            if (RigmeshNodeService.isRunning) {
                try {
                    startService(
                        Intent(this, RigmeshNodeService::class.java).apply {
                            action = RigmeshNodeService.ACTION_APPLY_PREFS
                        },
                    )
                } catch (_: Exception) {
                }
            }
            updateKeepScreenOnFlag()
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        btnAiAutonomyTier.setOnClickListener {
            val tiers = arrayOf(
                AiAutonomyTier.OFF,
                AiAutonomyTier.OBSERVE,
                AiAutonomyTier.OPERATOR,
                AiAutonomyTier.FULL,
            )
            val labels = arrayOf(
                "Off (disabled; E-Stop allowed)",
                "Observe (read-only screen, UI tree, files)",
                "Operator (tap/drag/type/nav, apps, files)",
                "Full (all operator capabilities)",
            )
            val currentIdx = tiers.indexOf(store.loadAppPrefs().aiAutonomyTier).coerceAtLeast(0)
            AlertDialog.Builder(this)
                .setTitle("AI Autonomy Tier")
                .setSingleChoiceItems(labels, currentIdx) { dialog, which ->
                    val chosen = tiers[which]
                    store.updateAppPrefs { it.copy(aiAutonomyTier = chosen) }
                    applyAgentPrefsToService(chosen != AiAutonomyTier.OFF)
                    if (chosen != AiAutonomyTier.OFF && !RigmeshInputAccessibilityService.isEnabled) {
                        Toast.makeText(
                            this,
                            "Enable Rigmesh in Accessibility Settings for screenshots, UI tree, and touch control.",
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                    refreshAutomationUi(store, RigmeshNodeService.currentStatus)
                    dialog.dismiss()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        swAgentUiTree.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(agentUiTreeEnabled = isChecked) }
            applyAgentPrefsToService(startIfNeeded = false)
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        swAgentClipboard.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(agentAllowClipboard = isChecked) }
            applyAgentPrefsToService(startIfNeeded = false)
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        btnAgentEstop.setOnClickListener {
            val nextStopped = !store.loadAppPrefs().agentEmergencyStopped
            store.updateAppPrefs { it.copy(agentEmergencyStopped = nextStopped) }
            if (RigmeshNodeService.isRunning) {
                try {
                    startService(Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_TOGGLE_AGENT_ESTOP
                        putExtra(RigmeshNodeService.EXTRA_ENABLED, nextStopped)
                    })
                } catch (_: Exception) {
                }
            }
            refreshAutomationUi(store, RigmeshNodeService.currentStatus)
        }

        btnHostPairingPin.setOnClickListener {
            val openNow = RigmeshNodeService.currentStatus.pairing.open
            if (openNow) {
                try {
                    startService(Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_CLOSE_PAIRING
                    })
                } catch (_: Exception) {
                }
                tvHostPairingPin.visibility = View.GONE
                btnHostPairingPin.text = "Open Pairing PIN (Let PCs Scan Me)"
            } else {
                val intent = Intent(this, RigmeshNodeService::class.java).apply {
                    action = RigmeshNodeService.ACTION_OPEN_PAIRING
                    putExtra(RigmeshNodeService.EXTRA_TTL_SECONDS, LanPairingCrypto.DEFAULT_WINDOW_SECONDS)
                }
                ContextCompat.startForegroundService(this, intent)
                tvLanPairStatus.text = "Opening LAN pairing window on UDP :${LanPairingCrypto.DEFAULT_DISCOVERY_PORT}..."
            }
        }

        btnScanLan.setOnClickListener {
            dismissKeyboard(etInvite)
            btnScanLan.isEnabled = false
            tvLanPairStatus.text = "Scanning local Wi-Fi for Rigmesh PCs..."
            Toast.makeText(this, "Scanning LAN for Rigmesh devices...", Toast.LENGTH_SHORT).show()
            Thread {
                val found = try {
                    LanPairingClient.discover(
                        identity = identity,
                        localLabel = "android-phone",
                        discoveryPort = LanPairingCrypto.DEFAULT_DISCOVERY_PORT,
                        timeoutMs = 1800,
                    )
                } catch (_: Throwable) {
                    emptyList()
                }
                val refreshed = if (store.loadAppPrefs().autoRefreshLanEndpoints && found.isNotEmpty()) {
                    try {
                        LanPairingClient.refreshPairedEndpoints(store, found)
                    } catch (_: Throwable) {
                        0
                    }
                } else {
                    0
                }
                runOnUiThread {
                    btnScanLan.isEnabled = true
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (refreshed > 0) {
                        refreshPairedUi(store, tvLanPairStatus, tvPool, btnSwitchHost, etHost, overwriteHostField = false)
                        Toast.makeText(this, "Refreshed $refreshed paired IP(s) on LAN.", Toast.LENGTH_SHORT).show()
                    }
                    showDiscoveredPeersDialog(
                        peers = found,
                        store = store,
                        identity = identity,
                        tvLanPairStatus = tvLanPairStatus,
                        tvPool = tvPool,
                        tvStream = tvStream,
                        btnSwitchHost = btnSwitchHost,
                        btnScanLan = btnScanLan,
                        etHost = etHost,
                        swWorker = swWorker,
                    )
                }
            }.start()
        }

        btnSwitchHost.setOnClickListener {
            val endpoints = store.loadPeerEndpoints()
            val trustPeers = store.loadTrustStore().allPeers().associateBy { it.peerId }
            val entries = endpoints.entries.toList()
            if (entries.isEmpty()) {
                Toast.makeText(this, "No saved peer endpoints yet.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val labels = entries.map { (peerId, ep) ->
                val label = trustPeers[peerId]?.label ?: peerId.take(14)
                "$label ($ep)"
            }.toTypedArray()
            AlertDialog.Builder(this)
                .setTitle("Switch Paired Host")
                .setItems(labels) { _, which ->
                    val chosen = entries[which]
                    store.saveLastHostEndpoint(chosen.value)
                    etHost.setText(chosen.value)
                    val label = trustPeers[chosen.key]?.label ?: chosen.key.take(14)
                    val msg = "Selected $label (${chosen.value})"
                    tvPool.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        btnCopyOffer.setOnClickListener {
            val offer = PairingManager.createPairingOffer(
                identity = identity,
                label = "android-phone",
                scopes = LanPairingClient.DEFAULT_ANDROID_SCOPES,
            )
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Rigmesh Pairing Offer", offer.toString()))
            val msg = "Copied pairing offer (${identity.peerId.take(14)}) to clipboard."
            tvHardware.text = msg
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
        }

        swWorker.setOnCheckedChangeListener { _, isChecked ->
            if (restoringAutomationUi) return@setOnCheckedChangeListener
            store.updateAppPrefs { it.copy(rememberedWorkerEnabled = isChecked) }
            if (isChecked) {
                ContextCompat.startForegroundService(
                    this,
                    Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_START
                    },
                )
            } else if (RigmeshNodeService.isRunning) {
                try {
                    startService(
                        Intent(this, RigmeshNodeService::class.java).apply {
                            action = RigmeshNodeService.ACTION_STOP
                        },
                    )
                } catch (_: Exception) {
                }
            }
            tvHardware.text = if (isChecked) {
                if (store.loadTrustStore().allPeers().any { !it.revoked }) {
                    "Worker listener started on port 45120 (discoverable on UDP :45121). Guardrails active."
                } else {
                    "Worker listener requested (loopback until paired; discoverable on UDP :45121)."
                }
            } else {
                "Worker listener stopped."
            }
        }

        if (initialPrefs.rememberedWorkerEnabled && !RigmeshNodeService.isWorkerEnabled) {
            try {
                ContextCompat.startForegroundService(
                    this,
                    Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_START
                    },
                )
            } catch (_: Exception) {
            }
        } else if (initialPrefs.unattendedRemoteControl && !RigmeshHostStreamService.isSharing) {
            try {
                ContextCompat.startForegroundService(
                    this,
                    Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_APPLY_PREFS
                    },
                )
            } catch (_: Exception) {
            }
        }

        btnRedeemInvite.setOnClickListener {
            dismissKeyboard(etInvite)
            val rawInput = etInvite.text?.toString()?.trim().orEmpty()
            if (rawInput.isEmpty()) {
                val msg = "Paste a pairing offer JSON, WAN invite JSON bundle, or code first."
                tvStream.text = msg
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val cleaned = extractJsonObjectOrRaw(rawInput)
            try {
                if (cleaned.startsWith("{")) {
                    val obj = JSONObject(cleaned)
                    if (obj.has("peer_id") && obj.has("public_key_b64")) {
                        val currentTrust = store.loadTrustStore()
                        val peer = PairingManager.parseAndTrustPeer(cleaned, currentTrust)
                        store.saveTrustStore(currentTrust)
                        val endpoint = obj.optString("endpoint", "").trim()
                        if (endpoint.isNotEmpty()) {
                            store.savePeerEndpoint(peer.peerId, endpoint)
                            etHost.setText(endpoint)
                        }
                        etInvite.setText("")
                        val msg = "Paired with ${peer.label} (${peer.peerId.take(14)})"
                        tvStream.text = msg
                        refreshPairedUi(store, tvLanPairStatus, tvPool, btnSwitchHost, etHost, overwriteHostField = endpoint.isNotEmpty())
                        restartWorkerIfEnabled(swWorker)
                        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                    } else {
                        val bundle = WanInviteClient.parseInviteBundle(cleaned)
                        val currentTrust = store.loadTrustStore()
                        val peer = WanInviteClient.trustHostFromInvite(bundle, currentTrust)
                        store.saveTrustStore(currentTrust)
                        if (!bundle.endpoint.isNullOrBlank()) {
                            store.savePeerEndpoint(peer.peerId, bundle.endpoint)
                            etHost.setText(bundle.endpoint)
                        }
                        etInvite.setText("")
                        val msg = "Imported WAN invite for ${peer.label} (${peer.peerId.take(14)}, max ${bundle.maxBitrateKbps} kbps)."
                        tvStream.text = msg
                        refreshPairedUi(store, tvLanPairStatus, tvPool, btnSwitchHost, etHost, overwriteHostField = !bundle.endpoint.isNullOrBlank())
                        restartWorkerIfEnabled(swWorker)
                        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                    }
                } else if (WanInviteClient.isValidInviteCode(cleaned)) {
                    val msg = "Invite code format valid. Provide the host JSON bundle with endpoint and Ed25519 key to pair."
                    tvStream.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                } else {
                    val msg = "Invalid invite format (expected XXXX-XXXX-XXXX-XXXX or JSON bundle)."
                    tvStream.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            } catch (t: Throwable) {
                val msg = "Invite rejected: ${t.message ?: "invalid"}"
                tvStream.text = msg
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            }
        }

        fun attachVideoDecoderIfReady(
            surface: Surface?,
            width: Int,
            height: Int,
            codecMime: String = activeVideoMime,
        ) {
            val created: HardwareVideoDecoder?
            val cachedKey: EncodedMediaFrame?
            val streamForIdr: StreamReceiverClient?
            val sidForIdr: String?
            synchronized(decoderLock) {
                videoDecoder?.release()
                videoDecoder = null
                if (surface == null) return
                activeVideoMime = codecMime
                videoWidth = width
                videoHeight = height
                created = HardwareVideoDecoder(
                    surface = surface,
                    codecMime = codecMime,
                    initialWidth = width,
                    initialHeight = height,
                    onFormatChanged = { w, h ->
                        videoWidth = w
                        videoHeight = h
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed) {
                                updateVideoSurfaceLayout()
                            }
                        }
                    },
                )
                videoDecoder = created
                cachedKey = lastKeyframeFrame
                streamForIdr = activeStreamClient
                sidForIdr = activeStreamSessionId
            }
            if (streamForIdr != null) {
                feedbackExecutor.execute {
                    val currentDec = synchronized(decoderLock) { videoDecoder }
                    if (cachedKey != null && created != null && currentDec === created) {
                        created.primeWithKeyframe(cachedKey)
                    }
                    if (!sidForIdr.isNullOrEmpty() && activeStreamClient === streamForIdr) {
                        try {
                            streamForIdr.requestIdr(sidForIdr)
                        } catch (_: Exception) {
                        }
                    }
                }
            }
        }

        surfaceStreamVideo.holder.addCallback(object : SurfaceHolder.Callback {
            override fun surfaceCreated(holder: SurfaceHolder) {
                activeSurface = holder.surface
                if (activeStreamClient != null) {
                    val needsAttach = synchronized(decoderLock) { videoDecoder == null }
                    if (needsAttach) {
                        attachVideoDecoderIfReady(holder.surface, videoWidth, videoHeight, activeVideoMime)
                    }
                }
                updateVideoSurfaceLayout()
            }

            override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
            }

            override fun surfaceDestroyed(holder: SurfaceHolder) {
                activeSurface = null
                synchronized(decoderLock) {
                    videoDecoder?.release()
                    videoDecoder = null
                }
            }
        })

        lateinit var connectStreamToHost: (String, Boolean) -> Unit

        fun scheduleAutoReconnectIfEnabled(reason: String) {
            val prefs = store.loadAppPrefs()
            if (manualDisconnect || !prefs.autoReconnectEnabled || isFinishing || isDestroyed) {
                return
            }
            if (autoReconnectRunnable != null) {
                return
            }
            val delayMs = autoReconnectBackoff.nextDelayMs()
            val sec = (delayMs / 1000L).coerceAtLeast(1L)
            tvStream.text = "$reason — auto-reconnecting in ${sec}s..."
            val runnable = Runnable {
                autoReconnectRunnable = null
                if (manualDisconnect || isFinishing || isDestroyed || activeStreamClient != null) {
                    return@Runnable
                }
                val latestPrefs = store.loadAppPrefs()
                if (!latestPrefs.autoReconnectEnabled) {
                    return@Runnable
                }
                Thread {
                    if (latestPrefs.autoRefreshLanEndpoints) {
                        try {
                            val found = LanPairingClient.discover(
                                identity = identity,
                                localLabel = "android-phone",
                                discoveryPort = LanPairingCrypto.DEFAULT_DISCOVERY_PORT,
                                timeoutMs = 1500,
                            )
                            if (found.isNotEmpty()) {
                                LanPairingClient.refreshPairedEndpoints(store, found)
                            }
                        } catch (_: Throwable) {
                        }
                    }
                    val trust = store.loadTrustStore()
                    val eps = store.loadPeerEndpoints()
                    val targetPeerId = AutoReconnectBackoff.resolveTargetPeerId(latestPrefs, trust, eps)
                    val resolvedEp = if (targetPeerId != null) {
                        eps[targetPeerId]
                    } else {
                        etHost.text?.toString()?.trim()?.takeIf { it.contains(':') }
                    }
                    runOnUiThread {
                        if (manualDisconnect || isFinishing || isDestroyed || activeStreamClient != null) {
                            return@runOnUiThread
                        }
                        if (!resolvedEp.isNullOrBlank()) {
                            etHost.setText(resolvedEp)
                            connectStreamToHost(resolvedEp, true)
                        } else {
                            tvStream.text = "Auto-reconnect paused: no paired host endpoint available."
                        }
                    }
                }.start()
            }
            autoReconnectRunnable = runnable
            mainHandler.postDelayed(runnable, delayMs)
        }

        connectStreamToHost = { rawTarget, isAuto ->
            val target = rawTarget.trim()
            if (target.isEmpty() || !target.contains(':')) {
                if (!isAuto) {
                    val msg = "Enter a paired host:port before connecting."
                    tvStream.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                }
            } else {
                val currentTrust = store.loadTrustStore()
                if (currentTrust.allPeers().isEmpty()) {
                    if (!isAuto) {
                        val msg = "Import a WAN invite or pair before connecting."
                        tvStream.text = msg
                        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                    }
                } else {
                    val host = target.substringBeforeLast(':')
                    val port = target.substringAfterLast(':').toIntOrNull()
                    if (port == null || port !in 1..65535) {
                        if (!isAuto) {
                            val msg = "Invalid port in $target."
                            tvStream.text = msg
                            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                        }
                    } else {
                        if (!isAuto) {
                            manualDisconnect = false
                            cancelAutoReconnect()
                            autoReconnectBackoff.reset()
                        }
                        val matchedPeerId = store.loadPeerEndpoints().entries.firstOrNull { it.value == target }?.key
                        store.saveLastHostEndpoint(target)
                        if (!matchedPeerId.isNullOrBlank()) {
                            store.updateAppPrefs { it.copy(lastConnectedPeerId = matchedPeerId) }
                        }
                        tvStream.text = "Connecting encrypted UDP stream & input..."
                        tvVideoStats.text = "Connecting live video stream..."
                        Thread {
                            val outcome = try {
                                disconnectRemoteSession()
                                val udp = AndroidUdpTransportClient(host, port, identity, currentTrust)
                                val rttMs = udp.probeRttMs()
                                udp.connect()
                                val isLan = isPrivateLanHost(host)
                                val stream = StreamReceiverClient(
                                    udpClient = udp,
                                    reassembler = FrameReassembler.forNetworkMode(isLan),
                                )
                                val feedbackTracker = RollingFeedbackTracker(initialRttMs = rttMs)
                                val peripherals = PeripheralRemoteClient(udpClient = udp)
                                val requestedProfile = JSONObject()
                                    .put("width", 1280)
                                    .put("height", 720)
                                    .put("fps", if (isLan) 60 else 30)
                                    .put("bitrate_kbps", if (isLan) 8000 else 4000)
                                    .put("video_codec", "h264")
                                val session = stream.openSession(
                                    applicationId = "desktop",
                                    profileJson = requestedProfile,
                                    preferSkipCrc = true,
                                    maxFragmentPayload = StreamReceiverClient.maxFragmentPayloadForMode(isLan),
                                )
                                val sessionId = session.optString("session_id", "")
                                val sessProfile = session.optJSONObject("profile")
                                val width = sessProfile?.optInt("width", 1280) ?: 1280
                                val height = sessProfile?.optInt("height", 720) ?: 720
                                val mime = if (sessProfile?.optString("video_codec", "h264") == "h265") {
                                    MediaFormat.MIMETYPE_VIDEO_HEVC
                                } else {
                                    MediaFormat.MIMETYPE_VIDEO_AVC
                                }
                                peripherals.acquireViewerInputLease()
                                val hidStatus = peripherals.status()
                                val driver = hidStatus.optString("driver", "unknown")
                                val isLive = driver == "native-hid-bridge"

                                sentHidEvents.set(0L)
                                decodedVideoFrames.set(0L)
                                lastInstantIdrNs.set(0L)
                                pendingTouchDx.set(0)
                                pendingTouchDy.set(0)
                                touchFlushQueued.set(false)
                                hostHidLive = isLive
                                hostHidDriver = driver
                                videoWidth = width
                                videoHeight = height
                                activeVideoMime = mime
                                lastKeyframeFrame = null
                                activeUdpClient = udp
                                activeUdpEndpoint = target
                                activeStreamClient = stream
                                activeFeedbackTracker = feedbackTracker
                                activePeripheralClient = peripherals
                                activeStreamSessionId = sessionId.takeIf { it.isNotEmpty() }

                                attachVideoDecoderIfReady(activeSurface, width, height, mime)
                                if (sessionId.isNotEmpty()) {
                                    stream.onIdrNeeded = {
                                        activeFeedbackTracker?.markIdrRequested()
                                        val nowNs = System.nanoTime()
                                        val prevNs = lastInstantIdrNs.get()
                                        if ((prevNs == 0L || nowNs - prevNs >= 350_000_000L) &&
                                            lastInstantIdrNs.compareAndSet(prevNs, nowNs)
                                        ) {
                                            feedbackExecutor.execute {
                                                val activeStream = activeStreamClient ?: return@execute
                                                val activeSid = activeStreamSessionId ?: return@execute
                                                try {
                                                    activeStream.reassembler.consumeIdrRecoveryFlag()
                                                    activeStream.requestIdr(activeSid)
                                                } catch (_: Exception) {
                                                }
                                            }
                                        }
                                    }
                                }
                                var fpsWindowStartMs = System.currentTimeMillis()
                                var fpsWindowFrames = 0
                                stream.onFrame { frame ->
                                    if (frame.track == MediaTrack.AUDIO) {
                                        if (frame.codec == "ima-adpcm" ||
                                            (frame.payload.size == 488 && frame.payload[3] == 0.toByte() && frame.payload[7] == 0.toByte())
                                        ) {
                                            val player = synchronized(decoderLock) {
                                                audioPlayer ?: ImaAdpcmAudioPlayer().also { audioPlayer = it }
                                            }
                                            player.playBlock(frame.payload)
                                        }
                                        return@onFrame
                                    }
                                    if (frame.track != MediaTrack.VIDEO) return@onFrame
                                    if (frame.isKeyframe) {
                                        lastKeyframeFrame = frame
                                    }
                                    val dec = synchronized(decoderLock) { videoDecoder }
                                    if (stream.reassembler.needsIdrRecovery()) {
                                        dec?.requestKeyframeWait()
                                    }
                                    dec?.decodeFrame(frame)
                                    val total = decodedVideoFrames.incrementAndGet()
                                    fpsWindowFrames++
                                    if (total == 1L || fpsWindowFrames >= 15) {
                                        val now = System.currentTimeMillis()
                                        val elapsedSec = ((now - fpsWindowStartMs).coerceAtLeast(1L)) / 1000.0
                                        val fps = fpsWindowFrames / elapsedSec
                                        fpsWindowStartMs = now
                                        fpsWindowFrames = 0
                                        val dropped = stream.reassembler.droppedVideoFrames()
                                        runOnUiThread {
                                            if (isFinishing || isDestroyed || activeStreamClient == null) return@runOnUiThread
                                            tvVideoStats.text = "LIVE ${videoWidth}x${videoHeight} • ${"%.0f".format(fps)} fps • $total frames (drop=$dropped)"
                                        }
                                    }
                                }

                                udp.startBackgroundReceiver()

                                if (sessionId.isNotEmpty()) {
                                    val consecutiveFeedbackFailures = AtomicInteger(0)
                                    feedbackFuture = feedbackExecutor.scheduleAtFixedRate({
                                        val activeStream = activeStreamClient ?: return@scheduleAtFixedRate
                                        val activeSid = activeStreamSessionId ?: return@scheduleAtFixedRate
                                        val tracker = activeFeedbackTracker ?: return@scheduleAtFixedRate
                                        try {
                                            if (activeUdpClient === udp && udp.isConnected) {
                                                runCatching { udp.probeRttMs(probeTimeoutMs = 500, maxAttempts = 1) }
                                                    .onSuccess { sample -> tracker.recordRttSample(sample) }
                                            }
                                            val stats = tracker.buildFeedbackStats(
                                                sessionId = activeSid,
                                                reassembler = activeStream.reassembler,
                                                decodeQueueDepth = 0,
                                            )
                                            activeStream.sendFeedback(stats)
                                            consecutiveFeedbackFailures.set(0)
                                        } catch (_: Exception) {
                                            if (consecutiveFeedbackFailures.incrementAndGet() >= 3 && activeUdpClient === udp) {
                                                disconnectRemoteSession()
                                                runOnUiThread {
                                                    if (!isFinishing && !isDestroyed && !manualDisconnect) {
                                                        tvVideoStats.text = "Connection lost"
                                                        scheduleAutoReconnectIfEnabled("Connection lost")
                                                    }
                                                }
                                            }
                                        }
                                    }, 2L, 2L, TimeUnit.SECONDS)
                                }

                                val modeText = if (isLive) "LIVE" else "DRY-RUN: $driver"
                                runOnUiThread {
                                    if (isFinishing || isDestroyed) return@runOnUiThread
                                    updateKeepScreenOnFlag()
                                    updateVideoSurfaceLayout()
                                    tvVideoStats.text = "Waiting for keyframe (${width}x${height})..."
                                    viewTouchpad.text = if (isLive) {
                                        "Remote Touchpad LIVE\nTap = Left Click • 2-Finger Tap = Right Click"
                                    } else {
                                        "Touchpad Connected (HOST DRY-RUN: $driver)\nRestart PC with -LiveHid to move cursor"
                                    }
                                }
                                Result.success("Connected (UDP RTT ${"%.1f".format(rttMs)} ms, HID=$modeText, session=${sessionId.take(10)})")
                            } catch (e: Exception) {
                                Result.failure(e)
                            }
                            runOnUiThread {
                                if (isFinishing || isDestroyed) return@runOnUiThread
                                outcome.onSuccess { msg ->
                                    cancelAutoReconnect()
                                    autoReconnectBackoff.reset()
                                    tvStream.text = msg
                                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                                }.onFailure { err ->
                                    tvVideoStats.text = "Video idle — connect failed"
                                    val msg = "Stream connect failed: ${err.message ?: "error"}"
                                    tvStream.text = msg
                                    if (!isAuto) {
                                        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                                    }
                                    if (!manualDisconnect && store.loadAppPrefs().autoReconnectEnabled) {
                                        scheduleAutoReconnectIfEnabled(msg)
                                    }
                                }
                            }
                        }.start()
                    }
                }
            }
        }

        btnConnectStream.setOnClickListener {
            connectStreamToHost(etHost.text?.toString()?.trim().orEmpty(), false)
        }

        fun updateTouchpadLabel(count: Long) {
            runOnUiThread {
                if (isFinishing || isDestroyed || activePeripheralClient == null) return@runOnUiThread
                viewTouchpad.text = if (hostHidLive) {
                    "Remote Touchpad LIVE ($count events sent)\nTap = Left Click • 2-Finger Tap = Right Click"
                } else {
                    "Touchpad Connected (HOST DRY-RUN: $hostHidDriver)\n$count events sent • Restart PC with -LiveHid"
                }
            }
        }

        val scaleDetector = ScaleGestureDetector(
            this,
            object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
                override fun onScale(detector: ScaleGestureDetector): Boolean {
                    val vw = videoViewportFrame.width.toFloat()
                    val vh = videoViewportFrame.height.toFloat()
                    val focusOffsetX = detector.focusX - (vw / 2f)
                    val focusOffsetY = detector.focusY - (vh / 2f)
                    videoZoomState.zoomBy(detector.scaleFactor, vw, vh, focusOffsetX, focusOffsetY)
                    applyVideoZoomTransform()
                    return true
                }
            },
        )
        val doubleTapResetDetector = GestureDetector(
            this,
            object : GestureDetector.SimpleOnGestureListener() {
                override fun onDoubleTap(e: MotionEvent): Boolean {
                    if (videoZoomState.isZoomed) {
                        videoZoomState.reset()
                        applyVideoZoomTransform()
                        return true
                    }
                    return false
                }
            },
        )

        fun attachTouchpadListener(targetView: View, enableZoomPan: Boolean = false) {
            var activePointerId = MotionEvent.INVALID_POINTER_ID
            var maxPointerCount = 0
            var wasMultiTouch = false
            var lastX = 0f
            var lastY = 0f
            var prevFocusX = 0f
            var prevFocusY = 0f
            var remX = 0f
            var remY = 0f
            var movedTotal = 0f
            var downTimeMs = 0L
            targetView.setOnTouchListener { v, ev ->
                if (enableZoomPan) {
                    scaleDetector.onTouchEvent(ev)
                    doubleTapResetDetector.onTouchEvent(ev)
                }
                val peripherals = activePeripheralClient
                if (peripherals == null) {
                    if (ev.actionMasked == MotionEvent.ACTION_DOWN) {
                        Toast.makeText(this, "Tap 'Connect Stream & Input' first.", Toast.LENGTH_SHORT).show()
                    }
                    return@setOnTouchListener enableZoomPan
                }
                when (ev.actionMasked) {
                    MotionEvent.ACTION_DOWN -> {
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                        activePointerId = ev.getPointerId(0)
                        maxPointerCount = 1
                        wasMultiTouch = false
                        lastX = ev.getX(0)
                        lastY = ev.getY(0)
                        remX = 0f
                        remY = 0f
                        movedTotal = 0f
                        downTimeMs = ev.eventTime
                        true
                    }
                    MotionEvent.ACTION_POINTER_DOWN -> {
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                        wasMultiTouch = true
                        if (ev.pointerCount > maxPointerCount) {
                            maxPointerCount = ev.pointerCount
                        }
                        if (ev.pointerCount >= 2) {
                            prevFocusX = (ev.getX(0) + ev.getX(1)) / 2f
                            prevFocusY = (ev.getY(0) + ev.getY(1)) / 2f
                        }
                        true
                    }
                    MotionEvent.ACTION_MOVE -> {
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                        if (ev.pointerCount == 1 && !wasMultiTouch) {
                            val idx = ev.findPointerIndex(activePointerId)
                            if (idx < 0) {
                                activePointerId = ev.getPointerId(0)
                                lastX = ev.getX(0)
                                lastY = ev.getY(0)
                                return@setOnTouchListener true
                            }
                            val rawStepX = ev.getX(idx) - lastX
                            val rawStepY = ev.getY(idx) - lastY
                            lastX = ev.getX(idx)
                            lastY = ev.getY(idx)
                            val stepX = if (enableZoomPan) videoZoomState.scalePointerDelta(rawStepX) else rawStepX
                            val stepY = if (enableZoomPan) videoZoomState.scalePointerDelta(rawStepY) else rawStepY
                            movedTotal += hypot(rawStepX.toDouble(), rawStepY.toDouble()).toFloat()
                            remX += stepX
                            remY += stepY
                            val dx = remX.toInt()
                            val dy = remY.toInt()
                            remX -= dx
                            remY -= dy
                            if (dx != 0 || dy != 0) {
                                pendingTouchDx.addAndGet(dx)
                                pendingTouchDy.addAndGet(dy)
                                if (touchFlushQueued.compareAndSet(false, true)) {
                                    hidSendExecutor.execute {
                                        while (true) {
                                            val fx = pendingTouchDx.getAndSet(0)
                                            val fy = pendingTouchDy.getAndSet(0)
                                            if (fx != 0 || fy != 0) {
                                                val hid = inputMapper.pointerMoveRel(fx, fy)
                                                val count = sentHidEvents.incrementAndGet()
                                                try {
                                                    peripherals.sendEvent(hid, preferDatagram = true)
                                                } catch (_: Exception) {
                                                }
                                                if (count == 1L || count % 10L == 0L) {
                                                    updateTouchpadLabel(count)
                                                }
                                            }
                                            touchFlushQueued.set(false)
                                            if (pendingTouchDx.get() == 0 && pendingTouchDy.get() == 0) break
                                            if (!touchFlushQueued.compareAndSet(false, true)) break
                                        }
                                    }
                                }
                            }
                        } else if (ev.pointerCount >= 2) {
                            val fx = (ev.getX(0) + ev.getX(1)) / 2f
                            val fy = (ev.getY(0) + ev.getY(1)) / 2f
                            val panDx = fx - prevFocusX
                            val panDy = fy - prevFocusY
                            prevFocusX = fx
                            prevFocusY = fy
                            movedTotal += hypot(panDx.toDouble(), panDy.toDouble()).toFloat()
                            if (enableZoomPan && videoZoomState.isZoomed && !scaleDetector.isInProgress) {
                                videoZoomState.panBy(
                                    deltaX = panDx,
                                    deltaY = panDy,
                                    viewportWidth = videoViewportFrame.width.toFloat(),
                                    viewportHeight = videoViewportFrame.height.toFloat(),
                                )
                                applyVideoZoomTransform()
                            }
                        }
                        true
                    }
                    MotionEvent.ACTION_POINTER_UP -> {
                        val upIndex = ev.actionIndex
                        val upPointerId = ev.getPointerId(upIndex)
                        if (upPointerId == activePointerId) {
                            val newIndex = if (upIndex == 0) 1 else 0
                            if (newIndex < ev.pointerCount) {
                                activePointerId = ev.getPointerId(newIndex)
                                lastX = ev.getX(newIndex)
                                lastY = ev.getY(newIndex)
                                remX = 0f
                                remY = 0f
                            }
                        }
                        true
                    }
                    MotionEvent.ACTION_UP -> {
                        v.parent?.requestDisallowInterceptTouchEvent(false)
                        val action = TouchGestureClassifier.classifyTap(
                            maxPointerCount = maxPointerCount,
                            movedDistancePx = movedTotal,
                            durationMs = ev.eventTime - downTimeMs,
                        )
                        val buttonCode = when (action) {
                            TouchTapAction.LEFT_CLICK -> 0
                            TouchTapAction.RIGHT_CLICK -> 1
                            TouchTapAction.NONE -> null
                        }
                        if (buttonCode != null) {
                            val down = inputMapper.pointerButton(buttonCode, true)
                            val up = inputMapper.pointerButton(buttonCode, false)
                            val count = sentHidEvents.addAndGet(2L)
                            hidSendExecutor.execute {
                                try {
                                    peripherals.sendEvent(down, preferDatagram = true)
                                    peripherals.sendEvent(up, preferDatagram = true)
                                } catch (_: Exception) {
                                }
                            }
                            updateTouchpadLabel(count)
                        }
                        activePointerId = MotionEvent.INVALID_POINTER_ID
                        maxPointerCount = 0
                        wasMultiTouch = false
                        true
                    }
                    MotionEvent.ACTION_CANCEL -> {
                        v.parent?.requestDisallowInterceptTouchEvent(false)
                        activePointerId = MotionEvent.INVALID_POINTER_ID
                        maxPointerCount = 0
                        wasMultiTouch = false
                        true
                    }
                    else -> false
                }
            }
        }
        attachTouchpadListener(viewTouchpad, enableZoomPan = false)
        attachTouchpadListener(videoViewportFrame, enableZoomPan = true)

        fun bindMouseButton(button: Button, code: Int) {
            button.setOnTouchListener { v, ev ->
                val peripherals = activePeripheralClient
                if (peripherals == null) {
                    if (ev.actionMasked == MotionEvent.ACTION_DOWN) {
                        Toast.makeText(this, "Tap 'Connect Stream & Input' first.", Toast.LENGTH_SHORT).show()
                    }
                    return@setOnTouchListener false
                }
                when (ev.actionMasked) {
                    MotionEvent.ACTION_DOWN -> {
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                        v.isPressed = true
                        val down = inputMapper.pointerButton(code, true)
                        val count = sentHidEvents.incrementAndGet()
                        hidSendExecutor.execute {
                            try {
                                peripherals.sendEvent(down, preferDatagram = true)
                            } catch (_: Exception) {
                            }
                        }
                        updateTouchpadLabel(count)
                        true
                    }
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                        v.parent?.requestDisallowInterceptTouchEvent(false)
                        v.isPressed = false
                        val up = inputMapper.pointerButton(code, false)
                        val count = sentHidEvents.incrementAndGet()
                        hidSendExecutor.execute {
                            try {
                                peripherals.sendEvent(up, preferDatagram = true)
                            } catch (_: Exception) {
                            }
                        }
                        updateTouchpadLabel(count)
                        true
                    }
                    else -> false
                }
            }
        }
        bindMouseButton(btnMouseLeft, 0)
        bindMouseButton(btnMouseRight, 1)
        bindMouseButton(btnFsMouseLeft, 0)
        bindMouseButton(btnFsMouseRight, 1)

        btnFullscreen.setOnClickListener { enterFullscreen() }
        btnExitFullscreen.setOnClickListener { exitFullscreen() }
        btnRotateFullscreen.setOnClickListener {
            fullscreenLandscape = !fullscreenLandscape
            requestedOrientation = if (fullscreenLandscape) {
                ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
            } else {
                ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
            }
        }
        btnScaleFullscreen.setOnClickListener {
            videoScaleMode = if (videoScaleMode == VideoScaleMode.FIT) {
                VideoScaleMode.FILL
            } else {
                VideoScaleMode.FIT
            }
            btnScaleFullscreen.text = if (videoScaleMode == VideoScaleMode.FIT) "Fit" else "Fill"
            store.updateAppPrefs {
                it.copy(preferredScaleMode = if (videoScaleMode == VideoScaleMode.FILL) "fill" else "fit")
            }
            updateVideoSurfaceLayout()
        }
        btnHideHud.setOnClickListener {
            hudVisible = false
            fullscreenHudBar.visibility = View.GONE
            tvVideoStats.visibility = View.GONE
            btnShowHud.visibility = View.VISIBLE
        }
        btnShowHud.setOnClickListener {
            hudVisible = true
            fullscreenHudBar.visibility = View.VISIBLE
            tvVideoStats.visibility = View.VISIBLE
            btnShowHud.visibility = View.GONE
        }
        btnFsDisconnect.setOnClickListener {
            exitFullscreen()
            btnPanicRelease.performClick()
        }

        btnPanicRelease.setOnClickListener {
            manualDisconnect = true
            cancelAutoReconnect()
            autoReconnectBackoff.reset()
            tvStream.text = "Sending release-all and closing remote session..."
            tvVideoStats.text = "Video idle — tap Connect Stream & Input"
            viewTouchpad.text = "Remote Touchpad (inactive until connected)"
            Thread {
                disconnectRemoteSession()
                stopNetworkSessions()
                runOnUiThread {
                    tvStream.text = "Disconnected and sent release-all."
                    refreshNetworkUi("Network tunnel, proxy, LAN forward, and VPN stopped.")
                }
            }.start()
        }

        RigmeshVpnService.onStateChanged = { _, message ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    val clean = PrivacySanitizer.sanitizeString(message)
                    synchronized(vpnStatusHistory) {
                        if (vpnStatusHistory.lastOrNull() != clean) {
                            vpnStatusHistory.addLast(clean)
                            while (vpnStatusHistory.size > 4) {
                                vpnStatusHistory.removeFirst()
                            }
                        }
                    }
                    refreshNetworkUi(synchronized(vpnStatusHistory) { vpnStatusHistory.joinToString("\n") })
                }
            }
        }
        refreshNetworkUi(null)

        swNetworkTls.setOnCheckedChangeListener { _, checked ->
            val currentText = etNetworkPort.text?.toString()?.trim().orEmpty()
            if (checked && currentText == "45130") {
                etNetworkPort.setText("45131")
            } else if (!checked && currentText == "45131") {
                etNetworkPort.setText("45130")
            }
        }

        btnNetSelfTest.setOnClickListener {
            val host = extractHostOnly(etHost.text?.toString().orEmpty())
            val useTls = swNetworkTls.isChecked
            val defaultPort = if (useTls) 45131 else 45130
            val port = etNetworkPort.text?.toString()?.trim()?.toIntOrNull() ?: defaultPort
            if (host.isEmpty() || port !in 1..65_535) {
                tvNetStatus.text = "Enter a valid paired host above and network port (1..65535)."
                return@setOnClickListener
            }
            val currentTrust = store.loadTrustStore()
            if (currentTrust.allPeers().none { !it.revoked }) {
                tvNetStatus.text = "Pair with a PC host before running the network self-test."
                return@setOnClickListener
            }
            btnNetSelfTest.isEnabled = false
            val rawLanTarget = etLanForwardTarget.text?.toString()?.trim().orEmpty()
            tvNetStatus.text = "Running live network self-test (port $port, TLS=$useTls)..."
            Thread {
                val report = runLiveNetworkSelfTest(
                    identity = identity,
                    trustStore = currentTrust,
                    host = host,
                    port = port,
                    useTls = useTls,
                    rawLanForwardTarget = rawLanTarget,
                )
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    btnNetSelfTest.isEnabled = true
                    tvNetStatus.text = report
                }
            }.start()
        }

        btnToggleSocksProxy.setOnClickListener {
            if (activeSocksServer != null) {
                Thread {
                    stopSocksProxyOnly()
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            refreshNetworkUi("Local SOCKS5 exit proxy stopped.")
                        }
                    }
                }.start()
                return@setOnClickListener
            }
            val host = extractHostOnly(etHost.text?.toString().orEmpty())
            val useTls = swNetworkTls.isChecked
            val defaultPort = if (useTls) 45131 else 45130
            val port = etNetworkPort.text?.toString()?.trim()?.toIntOrNull() ?: defaultPort
            if (host.isEmpty() || port !in 1..65_535) {
                tvNetStatus.text = "Enter a valid paired host above and network port (1..65535)."
                return@setOnClickListener
            }
            val currentTrust = store.loadTrustStore()
            if (currentTrust.allPeers().none { !it.revoked }) {
                tvNetStatus.text = "Pair with a PC host before starting the exit proxy."
                return@setOnClickListener
            }
            btnToggleSocksProxy.isEnabled = false
            tvNetStatus.text = "Connecting encrypted tunnel for local SOCKS5 proxy (:10808)..."
            Thread {
                var client: NetworkTunnelClient? = null
                var socks: LocalSocks5Server? = null
                val msg = try {
                    val profile = if (useTls) TrafficProfile.PublicWifi else TrafficProfile.DirectLan
                    client = NetworkTunnelClient(identity, currentTrust, profile = profile)
                    client.connect(host = host, port = port, useOuterTls = useTls)
                    socks = LocalSocks5Server(client, bindHost = "127.0.0.1", bindPort = 10_808)
                    val bound = socks.start()
                    activeProxyTunnelClient = client
                    activeSocksServer = socks
                    "SOCKS5 exit proxy active on 127.0.0.1:$bound (cipher=${client.activeCipherSuite()?.wireName ?: "unknown"}, pad=${client.activePaddingBucketBytes()}B, TLS=$useTls) [measured, android]"
                } catch (e: Exception) {
                    runCatching { socks?.close() }
                    runCatching { client?.close() }
                    "SOCKS5 proxy failed: ${PrivacySanitizer.sanitizeString(e.message ?: "error")}"
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    btnToggleSocksProxy.isEnabled = true
                    refreshNetworkUi(msg)
                }
            }.start()
        }

        btnToggleVpn.setOnClickListener {
            if (RigmeshVpnService.activeInstance?.currentState()?.running == true) {
                val stopIntent = Intent(this, RigmeshVpnService::class.java).apply {
                    action = RigmeshVpnService.ACTION_STOP
                }
                startService(stopIntent)
                refreshNetworkUi("Stopping Android VPN...")
                return@setOnClickListener
            }
            val host = extractHostOnly(etHost.text?.toString().orEmpty())
            val useTls = swNetworkTls.isChecked
            val defaultPort = if (useTls) 45131 else 45130
            val port = etNetworkPort.text?.toString()?.trim()?.toIntOrNull() ?: defaultPort
            if (host.isEmpty() || port !in 1..65_535) {
                tvNetStatus.text = "Enter a valid paired host above and network port (1..65535)."
                return@setOnClickListener
            }
            if (store.loadTrustStore().allPeers().none { !it.revoked }) {
                tvNetStatus.text = "Pair with a PC host before starting Android VPN."
                return@setOnClickListener
            }
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                pendingVpnStart = Triple(host, port, useTls)
                vpnPrepareLauncher.launch(prepareIntent)
            } else {
                startRigmeshVpnService(host, port, useTls)
            }
        }

        btnLanForwardCheck.setOnClickListener {
            dismissKeyboard(etLanForwardTarget)
            val host = extractHostOnly(etHost.text?.toString().orEmpty())
            val useTls = swNetworkTls.isChecked
            val defaultPort = if (useTls) 45131 else 45130
            val port = etNetworkPort.text?.toString()?.trim()?.toIntOrNull() ?: defaultPort
            if (host.isEmpty() || port !in 1..65_535) {
                tvNetStatus.text = "Enter a valid paired host above and network port (1..65535)."
                return@setOnClickListener
            }
            val currentTrust = store.loadTrustStore()
            if (currentTrust.allPeers().none { !it.revoked }) {
                tvNetStatus.text = "Pair with a PC host before checking a LAN forward route."
                return@setOnClickListener
            }
            val target = try {
                LanForwardTarget.parse(etLanForwardTarget.text?.toString().orEmpty())
            } catch (e: IllegalArgumentException) {
                tvNetStatus.text = e.message ?: "Invalid LAN forward target."
                return@setOnClickListener
            }
            btnLanForwardCheck.isEnabled = false
            tvNetStatus.text = "Checking LAN forward (${target.displayLabel()}) via port $port (TLS=$useTls)..."
            Thread {
                val report = runLanForwardCheck(identity, currentTrust, host, port, useTls, target)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    btnLanForwardCheck.isEnabled = true
                    tvNetStatus.text = report
                }
            }.start()
        }

        btnToggleLanForward.setOnClickListener {
            dismissKeyboard(etLanForwardTarget)
            if (activeLanForwardServer != null) {
                btnToggleLanForward.isEnabled = false
                Thread {
                    stopLanForwardOnly()
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            btnToggleLanForward.isEnabled = true
                            refreshNetworkUi("Local LAN forward stopped.")
                        }
                    }
                }.start()
                return@setOnClickListener
            }
            val host = extractHostOnly(etHost.text?.toString().orEmpty())
            val useTls = swNetworkTls.isChecked
            val defaultPort = if (useTls) 45131 else 45130
            val port = etNetworkPort.text?.toString()?.trim()?.toIntOrNull() ?: defaultPort
            if (host.isEmpty() || port !in 1..65_535) {
                tvNetStatus.text = "Enter a valid paired host above and network port (1..65535)."
                return@setOnClickListener
            }
            val currentTrust = store.loadTrustStore()
            if (currentTrust.allPeers().none { !it.revoked }) {
                tvNetStatus.text = "Pair with a PC host before starting local LAN forward."
                return@setOnClickListener
            }
            val target = try {
                LanForwardTarget.parse(etLanForwardTarget.text?.toString().orEmpty())
            } catch (e: IllegalArgumentException) {
                tvNetStatus.text = e.message ?: "Invalid LAN forward target."
                return@setOnClickListener
            }
            val startGen = lanForwardGeneration.incrementAndGet()
            btnToggleLanForward.isEnabled = false
            tvNetStatus.text = "Connecting encrypted tunnel for local LAN forward (:${LocalTcpForwardServer.DEFAULT_LOCAL_PORT})..."
            Thread {
                var client: NetworkTunnelClient? = null
                var forwarder: LocalTcpForwardServer? = null
                val msg = try {
                    val profile = if (useTls) TrafficProfile.PublicWifi else TrafficProfile.DirectLan
                    client = NetworkTunnelClient(identity, currentTrust, profile = profile)
                    client.connect(host = host, port = port, useOuterTls = useTls)
                    if (lanForwardGeneration.get() != startGen || isFinishing || isDestroyed) {
                        runCatching { client.close() }
                        "Local LAN forward start canceled."
                    } else {
                        forwarder = LocalTcpForwardServer(
                            tunnelClient = client,
                            target = target,
                            bindHost = "127.0.0.1",
                            bindPort = LocalTcpForwardServer.DEFAULT_LOCAL_PORT,
                        )
                        val bound = forwarder.start()
                        val installed = synchronized(lanForwardLock) {
                            if (lanForwardGeneration.get() == startGen && !isFinishing && !isDestroyed) {
                                activeLanForwardTunnelClient = client
                                activeLanForwardServer = forwarder
                                true
                            } else {
                                false
                            }
                        }
                        if (!installed) {
                            runCatching { forwarder.close() }
                            runCatching { client.close() }
                            "Local LAN forward start canceled."
                        } else {
                            "LAN forward active on 127.0.0.1:$bound -> ${target.displayLabel()} " +
                                "(cipher=${client.activeCipherSuite()?.wireName ?: "unknown"}, " +
                                "pad=${client.activePaddingBucketBytes()}B, TLS=$useTls) [measured, android]"
                        }
                    }
                } catch (e: Exception) {
                    runCatching { forwarder?.close() }
                    runCatching { client?.close() }
                    "LAN forward failed: ${PrivacySanitizer.sanitizeString(e.message ?: "error")}"
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    btnToggleLanForward.isEnabled = true
                    refreshNetworkUi(msg)
                }
            }.start()
        }

        btnBluetoothTest.setOnClickListener {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !BluetoothRfcommTransport.hasConnectPermission(this)) {
                bluetoothConnectPermissionLauncher.launch(Manifest.permission.BLUETOOTH_CONNECT)
            } else {
                startBluetoothTransportTestFlow()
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

        btnBsmRefresh.setOnClickListener {
            refreshBsmSnapshot(store, identity, etHost)
        }

        btnBsmStreamView.setOnClickListener {
            val target = resolveBsmTarget(store, etHost) ?: return@setOnClickListener
            val msg = getString(R.string.bsm_stream_launching)
            tvBsmStatus.text = msg
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            mainScrollView.post {
                mainScrollView.smoothScrollTo(0, inlineVideoSlot.top)
            }
            if (activeStreamClient == null || activeUdpEndpoint != target.endpoint) {
                btnConnectStream.performClick()
            }
        }

        btnBsmEstop.setOnClickListener {
            val target = resolveBsmTarget(store, etHost) ?: return@setOnClickListener
            AlertDialog.Builder(this)
                .setTitle(R.string.bsm_confirm_estop_title)
                .setMessage(R.string.bsm_confirm_estop_message)
                .setPositiveButton(R.string.bsm_btn_estop) { _, _ ->
                    runBsmEstop(target, identity)
                }
                .setNegativeButton(R.string.bsm_confirm_cancel, null)
                .show()
        }

        btnTogglePhoneShare.setOnClickListener {
            if (RigmeshHostStreamService.isSharing) {
                startService(Intent(this, RigmeshHostStreamService::class.java).apply {
                    action = RigmeshHostStreamService.ACTION_STOP
                })
                refreshPhoneHostUi("Stopping phone screen sharing...")
            } else {
                val activePeers = store.loadTrustStore().allPeers().filter { !it.revoked }
                if (activePeers.isEmpty()) {
                    val msg = "Pair at least one PC before sharing this phone screen."
                    tvPhoneHostStatus.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                    return@setOnClickListener
                }
                val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
                mediaProjectionLauncher.launch(mpm.createScreenCaptureIntent())
            }
        }

        btnEnableAccessibility.setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }

        RigmeshHostStreamService.onStateChanged = { _, msg ->
            if (!isFinishing && !isDestroyed) {
                refreshPhoneHostUi(msg)
            }
        }
        refreshPhoneHostUi(null)

        swAutoUpdateView.setOnCheckedChangeListener { _, isChecked ->
            store.saveAutoUpdateEnabled(isChecked)
            if (isChecked) {
                tvUpdate.text = "Auto-update enabled — checking GitHub Releases..."
                checkForUpdates(installedVersion, tvUpdate, manual = false)
            } else {
                tvUpdate.text = "Auto-update paused. Tap Check for updates anytime."
            }
        }

        btnUpdate.setOnClickListener {
            checkForUpdates(installedVersion, tvUpdate, manual = true)
        }

        checkForUpdates(installedVersion, tvUpdate, manual = false)
        updatePollFuture = feedbackExecutor.scheduleWithFixedDelay({
            if (!isFinishing && !isDestroyed && store.loadAutoUpdateEnabled()) {
                checkForUpdates(installedVersion, tvUpdate, manual = false)
            }
        }, 5L, 5L, TimeUnit.MINUTES)

        if (initialPrefs.autoReconnectEnabled) {
            val startupTargetPeerId = AutoReconnectBackoff.resolveTargetPeerId(
                initialPrefs,
                store.loadTrustStore(),
                store.loadPeerEndpoints(),
            )
            val startupEndpoint = if (startupTargetPeerId != null) {
                store.loadPeerEndpoints()[startupTargetPeerId]
            } else {
                null
            }
            if (!startupEndpoint.isNullOrBlank()) {
                etHost.setText(startupEndpoint)
                mainHandler.postDelayed({
                    if (!isFinishing && !isDestroyed && !manualDisconnect && activeStreamClient == null && store.loadAppPrefs().autoReconnectEnabled) {
                        connectStreamToHost(startupEndpoint, true)
                    }
                }, 350L)
            }
        }
    }

    private fun checkForUpdates(installedVersion: String, tvUpdate: TextView, manual: Boolean) {
        if (!manual && !::nodeStore.isInitialized) return
        if (!manual && !nodeStore.loadAutoUpdateEnabled()) return
        if (!updateCheckInFlight.compareAndSet(false, true)) {
            return
        }
        lastUpdateCheckMs = System.currentTimeMillis()
        if (manual) {
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    tvUpdate.text = "Checking GitHub Releases..."
                }
            }
        }
        Thread {
            try {
                val lastEtag = nodeStore.loadLastUpdateEtag()
                val check = GitHubApkUpdater.checkLatest(
                    currentVersion = installedVersion,
                    lastEtag = if (manual) null else lastEtag,
                )
                if (check.etag != null && check.etag != lastEtag) {
                    nodeStore.saveLastUpdateEtag(check.etag)
                }
                val installableRel = GitHubApkUpdater.isInstallableSignedRelease(check)
                if (installableRel != null) {
                    val outDir = File(cacheDir, "updates")
                    val cached = GitHubApkUpdater.cachedVerifiedApk(outDir, installableRel)
                    val verified = if (cached != null) {
                        cached
                    } else {
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed) {
                                tvUpdate.text = "Downloading ${installableRel.tagName}..."
                            }
                        }
                        GitHubApkUpdater.downloadAndVerifyApk(installableRel, outDir)
                    }
                    GitHubApkUpdater.cleanupOldApks(outDir, verified.name)
                    pendingVerifiedApk = installableRel.tagName to verified
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            tvUpdate.text = "Verified ${installableRel.tagName} (${verified.name})."
                            maybeInstallPendingApk(forceManual = manual)
                        }
                    }
                } else {
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        if (manual) {
                            tvUpdate.text = if (check.updateAvailable && check.release?.apkName.isNullOrBlank()) {
                                "Update ${check.latestVersion} found, but no signed installable APK is published yet."
                            } else {
                                check.message
                            }
                        } else if (check.updateAvailable) {
                            tvUpdate.text = "Update ${check.latestVersion} found (waiting for signed APK)."
                        }
                    }
                }
            } catch (e: Exception) {
                if (manual) {
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            tvUpdate.text = "Update check unavailable: ${e.message ?: "offline"}"
                        }
                    }
                }
            } finally {
                updateCheckInFlight.set(false)
            }
        }.start()
    }

    private fun maybeInstallPendingApk(forceManual: Boolean = false) {
        val pending = pendingVerifiedApk ?: return
        val (tagName, verifiedApk) = pending
        if (!verifiedApk.isFile) {
            pendingVerifiedApk = null
            return
        }
        val allowAuto = forceManual || (::nodeStore.isInitialized && nodeStore.loadAutoUpdateEnabled())
        val isStreaming = activeStreamClient != null
        val canLaunchNow = AutoUpdateCoordinator.shouldLaunchInstallerNow(
            autoUpdateEnabled = allowAuto,
            isStreaming = isStreaming,
            isFullscreen = isFullscreen,
            tagName = tagName,
            lastLaunchedTag = if (forceManual) null else lastLaunchedUpdateTag,
        )
        if (!canLaunchNow) {
            if (isStreaming || isFullscreen) {
                tvUpdateView.text = "Verified $tagName ready — will install when stream ends."
            }
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            tvUpdateView.text = "Verified $tagName ready — allow Rigmesh to install updates."
            AlertDialog.Builder(this)
                .setTitle("Allow Automatic Updates")
                .setMessage("Rigmesh verified $tagName (SHA-256). Grant \"Install unknown apps\" once so future updates open in 1 tap.")
                .setPositiveButton("Allow Installs from Rigmesh") { _, _ ->
                    try {
                        startActivity(
                            Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:$packageName"),
                            )
                        )
                    } catch (_: Exception) {
                    }
                }
                .setNegativeButton("Later", null)
                .show()
            return
        }
        lastLaunchedUpdateTag = tagName
        tvUpdateView.text = "Installing $tagName (tap Update to confirm)..."
        startActivity(GitHubApkUpdater.createInstallIntent(this, verifiedApk))
    }

    private fun refreshPairedUi(
        store: PersistentNodeStore,
        tvLanPairStatus: TextView,
        tvPool: TextView,
        btnSwitchHost: Button,
        etHost: TextInputEditText,
        overwriteHostField: Boolean,
    ) {
        val activePeers = store.loadTrustStore().allPeers().filter { !it.revoked }
        val endpoints = store.loadPeerEndpoints()
        val lastHost = store.loadLastHostEndpoint()
        if (activePeers.isEmpty()) {
            tvLanPairStatus.text = "Not paired yet. Start pairing on a PC, then tap Scan."
            btnSwitchHost.visibility = View.GONE
            return
        }
        val names = activePeers.joinToString(", ") { it.label }
        val summary = "Paired with ${activePeers.size} device(s): $names"
        tvLanPairStatus.text = summary
        tvPool.text = summary
        btnSwitchHost.visibility = if (endpoints.isNotEmpty()) View.VISIBLE else View.GONE
        if (!lastHost.isNullOrBlank() && (overwriteHostField || etHost.text.isNullOrBlank())) {
            etHost.setText(lastHost)
        }
    }

    private fun showDiscoveredPeersDialog(
        peers: List<DiscoveredLanPeer>,
        store: PersistentNodeStore,
        identity: org.valgorithms.rigmesh.security.DeviceIdentity,
        tvLanPairStatus: TextView,
        tvPool: TextView,
        tvStream: TextView,
        btnSwitchHost: Button,
        btnScanLan: Button,
        etHost: TextInputEditText,
        swWorker: SwitchMaterial,
    ) {
        if (peers.isEmpty()) {
            tvLanPairStatus.text = "No Rigmesh PCs responded on Wi-Fi yet."
            AlertDialog.Builder(this)
                .setTitle("No PCs Found")
                .setMessage("Make sure scripts\\start-windows.ps1 -Pair (or php bin/rigmesh pair-lan) is running on your PC on the same Wi-Fi network, and Private-network firewall rules allow UDP 45121.")
                .setPositiveButton("Retry") { _, _ -> btnScanLan.performClick() }
                .setNeutralButton("Enter IP Manually") { _, _ ->
                    showManualIpDialog(store, identity, tvLanPairStatus, tvPool, tvStream, btnSwitchHost, etHost, swWorker)
                }
                .setNegativeButton("Close", null)
                .show()
            return
        }
        tvLanPairStatus.text = "Found ${peers.size} device(s) on LAN. Select one to pair."
        val labels = peers.map { p ->
            val badge = if (p.pairingOpen) " [PAIRING OPEN]" else " [open --pair on PC]"
            "${p.label} (${p.osEnv}, ${p.peerId.take(14)})$badge"
        }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Select Rigmesh Device")
            .setItems(labels) { _, which ->
                val chosen = peers[which]
                showPinEntryDialog(
                    targetHost = chosen.hostIp,
                    displayName = chosen.label,
                    discoveryPort = chosen.discoveryPort,
                    expectedPeerId = chosen.peerId,
                    store = store,
                    identity = identity,
                    tvLanPairStatus = tvLanPairStatus,
                    tvPool = tvPool,
                    tvStream = tvStream,
                    btnSwitchHost = btnSwitchHost,
                    etHost = etHost,
                    swWorker = swWorker,
                )
            }
            .setNeutralButton("Enter IP Manually") { _, _ ->
                showManualIpDialog(store, identity, tvLanPairStatus, tvPool, tvStream, btnSwitchHost, etHost, swWorker)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showManualIpDialog(
        store: PersistentNodeStore,
        identity: org.valgorithms.rigmesh.security.DeviceIdentity,
        tvLanPairStatus: TextView,
        tvPool: TextView,
        tvStream: TextView,
        btnSwitchHost: Button,
        etHost: TextInputEditText,
        swWorker: SwitchMaterial,
    ) {
        val input = EditText(this).apply {
            hint = "PC LAN IP (e.g. 192.168.1.25)"
            inputType = InputType.TYPE_CLASS_TEXT
            setPadding(48, 32, 48, 24)
        }
        AlertDialog.Builder(this)
            .setTitle("Pair by IP Address")
            .setView(input)
            .setPositiveButton("Next (PIN)") { _, _ ->
                val host = input.text?.toString()?.trim().orEmpty()
                if (host.isEmpty()) {
                    Toast.makeText(this, "Enter an IP address first.", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                showPinEntryDialog(
                    targetHost = host,
                    displayName = host,
                    discoveryPort = LanPairingCrypto.DEFAULT_DISCOVERY_PORT,
                    expectedPeerId = null,
                    store = store,
                    identity = identity,
                    tvLanPairStatus = tvLanPairStatus,
                    tvPool = tvPool,
                    tvStream = tvStream,
                    btnSwitchHost = btnSwitchHost,
                    etHost = etHost,
                    swWorker = swWorker,
                )
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showPinEntryDialog(
        targetHost: String,
        displayName: String,
        discoveryPort: Int,
        expectedPeerId: String?,
        store: PersistentNodeStore,
        identity: org.valgorithms.rigmesh.security.DeviceIdentity,
        tvLanPairStatus: TextView,
        tvPool: TextView,
        tvStream: TextView,
        btnSwitchHost: Button,
        etHost: TextInputEditText,
        swWorker: SwitchMaterial,
    ) {
        val pinInput = EditText(this).apply {
            hint = "6-digit PIN"
            inputType = InputType.TYPE_CLASS_NUMBER
            setPadding(48, 32, 48, 24)
        }
        AlertDialog.Builder(this)
            .setTitle("Pair with $displayName")
            .setMessage("Enter the 6-digit PIN shown on $displayName.")
            .setView(pinInput)
            .setPositiveButton("Pair") { _, _ ->
                val rawPin = pinInput.text?.toString()?.trim().orEmpty()
                tvLanPairStatus.text = "Verifying 6-digit PIN with $displayName..."
                Thread {
                    val outcome = try {
                        val trust = store.loadTrustStore()
                        val res = LanPairingClient.pairWithPin(
                            identity = identity,
                            trustStore = trust,
                            localLabel = "android-phone",
                            targetHost = targetHost,
                            discoveryPort = discoveryPort,
                            pin = rawPin,
                            expectedHostPeerId = expectedPeerId,
                        )
                        store.saveTrustStore(trust)
                        store.savePeerEndpoint(res.peer.peerId, res.hostEndpoint)
                        Result.success(res)
                    } catch (t: Throwable) {
                        Result.failure(t)
                    }
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        outcome.onSuccess { res ->
                            val msg = "Paired with ${res.peer.label} (${res.peer.peerId.take(14)})"
                            tvStream.text = msg
                            refreshPairedUi(store, tvLanPairStatus, tvPool, btnSwitchHost, etHost, overwriteHostField = true)
                            restartWorkerIfEnabled(swWorker)
                            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                        }.onFailure { err ->
                            val msg = "PIN pairing failed: ${err.message ?: "error"}"
                            tvLanPairStatus.text = msg
                            tvStream.text = msg
                            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                        }
                    }
                }.start()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun restartWorkerIfEnabled(swWorker: SwitchMaterial) {
        if (!swWorker.isChecked) return
        if (RigmeshNodeService.isRunning) {
            try {
                startService(Intent(this, RigmeshNodeService::class.java).apply { action = RigmeshNodeService.ACTION_STOP })
            } catch (_: Exception) {
            }
        }
        ContextCompat.startForegroundService(
            this,
            Intent(this, RigmeshNodeService::class.java).apply { action = RigmeshNodeService.ACTION_START },
        )
    }

    private fun dismissKeyboard(view: View) {
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.hideSoftInputFromWindow(view.windowToken, 0)
    }

    private fun extractJsonObjectOrRaw(input: String): String {
        val stripped = input.removePrefix("\uFEFF").trim()
        if (stripped.startsWith("{")) return stripped
        val start = stripped.indexOf('{')
        val end = stripped.lastIndexOf('}')
        return if (start >= 0 && end > start) stripped.substring(start, end + 1) else stripped
    }

    private fun updateVideoSurfaceLayout() {
        val cw = videoViewportFrame.width
        val ch = videoViewportFrame.height
        if (cw <= 0 || ch <= 0) return
        val target = VideoViewportLayout.computeSurfaceSize(
            containerWidth = cw,
            containerHeight = ch,
            videoWidth = videoWidth,
            videoHeight = videoHeight,
            scaleMode = videoScaleMode,
        )
        if (target.width <= 0 || target.height <= 0) return
        val currentParams = surfaceStreamVideo.layoutParams as? FrameLayout.LayoutParams
        val needsUpdate = currentParams == null ||
            currentParams.width != target.width ||
            currentParams.height != target.height ||
            currentParams.gravity != Gravity.CENTER
        if (!needsUpdate) return
        val apply = {
            val lp = (surfaceStreamVideo.layoutParams as? FrameLayout.LayoutParams)
                ?: FrameLayout.LayoutParams(target.width, target.height, Gravity.CENTER)
            lp.width = target.width
            lp.height = target.height
            lp.gravity = Gravity.CENTER
            surfaceStreamVideo.layoutParams = lp
        }
        if (videoViewportFrame.isInLayout) {
            surfaceStreamVideo.post {
                apply()
                applyVideoZoomTransform()
            }
        } else {
            apply()
            applyVideoZoomTransform()
        }
    }

    private fun applyVideoZoomTransform() {
        val transform = videoZoomState.currentTransform(
            viewportWidth = videoViewportFrame.width.toFloat(),
            viewportHeight = videoViewportFrame.height.toFloat(),
        )
        surfaceStreamVideo.scaleX = transform.scale
        surfaceStreamVideo.scaleY = transform.scale
        surfaceStreamVideo.translationX = transform.translateX
        surfaceStreamVideo.translationY = transform.translateY
        if (::btnResetZoom.isInitialized) {
            btnResetZoom.visibility = if (videoZoomState.isZoomed) View.VISIBLE else View.GONE
            if (videoZoomState.isZoomed) {
                btnResetZoom.text = "${"%.1f".format(transform.scale)}x"
            }
        }
    }

    private fun hideSystemBars() {
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        controller.hide(WindowInsetsCompat.Type.systemBars())
    }

    private fun showSystemBars() {
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.show(WindowInsetsCompat.Type.systemBars())
    }

    private fun enterFullscreen() {
        if (isFullscreen) return
        isFullscreen = true
        fullscreenLandscape = true
        hudVisible = true
        backPressedCallback.isEnabled = true

        (videoViewportFrame.parent as? ViewGroup)?.removeView(videoViewportFrame)
        fullscreenVideoSlot.addView(
            videoViewportFrame,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        mainScrollView.visibility = View.GONE
        fullscreenOverlay.visibility = View.VISIBLE
        fullscreenHudBar.visibility = View.VISIBLE
        tvVideoStats.visibility = View.VISIBLE
        btnShowHud.visibility = View.GONE

        updateKeepScreenOnFlag()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val params = window.attributes
            originalCutoutMode = params.layoutInDisplayCutoutMode
            params.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
            window.attributes = params
        }
        requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
        hideSystemBars()
        videoViewportFrame.post { updateVideoSurfaceLayout() }
    }

    private fun exitFullscreen() {
        if (!isFullscreen) return
        isFullscreen = false
        hudVisible = true
        backPressedCallback.isEnabled = false

        (videoViewportFrame.parent as? ViewGroup)?.removeView(videoViewportFrame)
        inlineVideoSlot.addView(
            videoViewportFrame,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        fullscreenOverlay.visibility = View.GONE
        mainScrollView.visibility = View.VISIBLE
        fullscreenHudBar.visibility = View.VISIBLE
        tvVideoStats.visibility = View.VISIBLE
        btnShowHud.visibility = View.GONE

        showSystemBars()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val params = window.attributes
            params.layoutInDisplayCutoutMode = originalCutoutMode
            window.attributes = params
        }
        requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
        updateKeepScreenOnFlag()
        videoViewportFrame.post {
            updateVideoSurfaceLayout()
            maybeInstallPendingApk()
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && isFullscreen) {
            hideSystemBars()
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        videoViewportFrame.post { updateVideoSurfaceLayout() }
        if (isFullscreen) {
            hideSystemBars()
        }
    }

    private fun disconnectRemoteSession() {
        feedbackFuture?.cancel(true)
        feedbackFuture = null
        synchronized(decoderLock) {
            videoDecoder?.release()
            videoDecoder = null
            audioPlayer?.release()
            audioPlayer = null
            lastKeyframeFrame = null
            activeVideoMime = MediaFormat.MIMETYPE_VIDEO_AVC
        }
        val peripherals = activePeripheralClient
        val stream = activeStreamClient
        val sessionId = activeStreamSessionId
        val udp = activeUdpClient
        activePeripheralClient = null
        activeStreamClient = null
        activeFeedbackTracker = null
        activeStreamSessionId = null
        activeUdpClient = null
        activeUdpEndpoint = null
        hostHidLive = false
        hostHidDriver = ""
        sentHidEvents.set(0L)
        decodedVideoFrames.set(0L)
        videoZoomState.reset()
        runOnUiThread {
            if (::surfaceStreamVideo.isInitialized && ::videoViewportFrame.isInitialized) {
                applyVideoZoomTransform()
            }
            if (!isFinishing && !isDestroyed) {
                updateKeepScreenOnFlag()
                maybeInstallPendingApk()
            }
        }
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

    private fun refreshPhoneHostUi(statusOverride: String?) {
        if (!::tvPhoneHostStatus.isInitialized || !::btnTogglePhoneShare.isInitialized) return
        val sharing = RigmeshHostStreamService.isSharing
        val touchEnabled = RigmeshInputAccessibilityService.isEnabled
        btnTogglePhoneShare.text = if (sharing) {
            "Stop Sharing Phone Screen"
        } else {
            "Share Phone Screen & Control (UDP :45120)"
        }
        tvPhoneHostStatus.text = statusOverride ?: if (sharing) {
            val touchLabel = if (touchEnabled) "Remote Touch READY" else "Video Only (enable Accessibility for touch)"
            "Sharing phone screen on UDP :${RigmeshHostStreamService.HOST_UDP_PORT} • $touchLabel (${RigmeshHostStreamService.powerLockState.summaryLabel()})"
        } else {
            val touchLabel = if (touchEnabled) "Accessibility enabled" else "Accessibility OFF (observe-only until enabled)"
            "Phone screen sharing is OFF • $touchLabel"
        }
        updateKeepScreenOnFlag()
    }

    private fun formatRemaining(seconds: Int): String {
        val safe = seconds.coerceAtLeast(0)
        val mins = safe / 60
        val secs = safe % 60
        return "${mins}m ${"%02d".format(secs)}s"
    }

    private fun refreshHostPairingUi(status: HostNodeStatus) {
        if (!::btnHostPairingPin.isInitialized || !::tvHostPairingPin.isInitialized) return
        val window = status.pairing
        val nowUnix = System.currentTimeMillis() / 1000L
        val liveRemaining = if (window.open) (window.expiresAtUnix - nowUnix).toInt().coerceAtLeast(0) else 0
        val openNow = window.open && liveRemaining > 0 && window.formattedPin != null

        if (openNow) {
            btnHostPairingPin.text = "Close Pairing PIN"
            tvHostPairingPin.visibility = View.VISIBLE
            val portLabel = if (status.discoveryPort > 0) status.discoveryPort else LanPairingCrypto.DEFAULT_DISCOVERY_PORT
            tvHostPairingPin.text = "PIN: ${window.formattedPin}  (${formatRemaining(liveRemaining)} left) • UDP :$portLabel\nOn Aurora/PC: click Scan LAN & Pair and enter this PIN."
            startPairingUiTicker()
        } else {
            btnHostPairingPin.text = "Open Pairing PIN (Let PCs Scan Me)"
            tvHostPairingPin.visibility = View.GONE
            stopPairingUiTicker()
        }

        if (::tvLanPairStatusView.isInitialized && status.discoveryPort > 0 && !openNow) {
            val pairedCount = if (::nodeStore.isInitialized) {
                nodeStore.loadTrustStore().allPeers().count { !it.revoked }
            } else {
                0
            }
            if (pairedCount == 0) {
                tvLanPairStatusView.text = "Discoverable on UDP :${status.discoveryPort}. Open a Pairing PIN or tap Scan."
            }
        }
    }

    private fun startPairingUiTicker() {
        if (pairingUiTickFuture != null) return
        try {
            pairingUiTickFuture = feedbackExecutor.scheduleWithFixedDelay({
                runOnUiThread {
                    if (isFinishing || isDestroyed) {
                        stopPairingUiTicker()
                        return@runOnUiThread
                    }
                    val status = RigmeshNodeService.currentStatus
                    if (!status.pairing.open) {
                        refreshHostPairingUi(status)
                        stopPairingUiTicker()
                    } else {
                        refreshHostPairingUi(status)
                    }
                }
            }, 1L, 1L, TimeUnit.SECONDS)
        } catch (_: Exception) {
        }
    }

    private fun stopPairingUiTicker() {
        pairingUiTickFuture?.cancel(false)
        pairingUiTickFuture = null
    }

    override fun onResume() {
        super.onResume()
        refreshPhoneHostUi(null)
        refreshHostPairingUi(RigmeshNodeService.currentStatus)
        if (::nodeStore.isInitialized) {
            refreshAutomationUi(nodeStore, RigmeshNodeService.currentStatus)
        }
        updateKeepScreenOnFlag()
        if (::nodeStore.isInitialized && ::tvUpdateView.isInitialized && nodeStore.loadAutoUpdateEnabled()) {
            maybeInstallPendingApk()
            val now = System.currentTimeMillis()
            if (AutoUpdateCoordinator.shouldPollNow(now, lastUpdateCheckMs, 120_000L)) {
                checkForUpdates(installedVersionName, tvUpdateView, manual = false)
            }
        }
    }

    private data class BsmTarget(
        val endpoint: String,
        val host: String,
        val port: Int,
        val trustStore: TrustStore,
        val peerId: String?,
    )

    private fun resolveBsmTarget(store: PersistentNodeStore, etHost: TextInputEditText): BsmTarget? {
        val target = etHost.text?.toString()?.trim().orEmpty()
        if (target.isEmpty() || !target.contains(':')) {
            val msg = getString(R.string.bsm_err_no_host)
            tvBsmStatus.text = msg
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            return null
        }
        val currentTrust = store.loadTrustStore()
        if (currentTrust.allPeers().none { !it.revoked }) {
            val msg = getString(R.string.bsm_err_not_paired)
            tvBsmStatus.text = msg
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            return null
        }
        val host = target.substringBeforeLast(':')
        val port = target.substringAfterLast(':').toIntOrNull()
        if (host.isBlank() || port == null || port !in 1..65535) {
            val msg = getString(R.string.bsm_err_invalid_port, PrivacySanitizer.sanitizeString(target))
            tvBsmStatus.text = msg
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            return null
        }
        val matchedPeerId = store.loadPeerEndpoints().entries.firstOrNull { it.value == target }?.key
        return BsmTarget(
            endpoint = target,
            host = host,
            port = port,
            trustStore = currentTrust,
            peerId = matchedPeerId,
        )
    }

    private fun createBsmClient(target: BsmTarget, identity: DeviceIdentity): BsmOperatorClient {
        // Always use a dedicated TCP RM01 session so BSM ops never hijack an active UDP stream.
        return BsmOperatorClient.fromTcp(AndroidPoolClient(identity, target.trustStore), target.host, target.port)
    }

    private fun refreshBsmSnapshot(
        store: PersistentNodeStore,
        identity: DeviceIdentity,
        etHost: TextInputEditText,
    ) {
        val target = resolveBsmTarget(store, etHost) ?: return
        btnBsmRefresh.isEnabled = false
        tvBsmStatus.text = getString(R.string.bsm_loading_snapshot)
        Thread {
            val outcome = try {
                val client = createBsmClient(target, identity)
                Result.success(client.panelSnapshot(target.peerId))
            } catch (e: Exception) {
                Result.failure(e)
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                btnBsmRefresh.isEnabled = true
                outcome.onSuccess { snapshot ->
                    applyBsmSnapshot(snapshot, store, identity, etHost)
                }.onFailure { err ->
                    val detail = PrivacySanitizer.sanitizeString(err.message ?: "offline")
                    tvBsmStatus.text = "BSM refresh failed: $detail"
                }
            }
        }.start()
    }

    private fun applyBsmSnapshot(
        snapshot: BsmPanelSnapshot,
        store: PersistentNodeStore,
        identity: DeviceIdentity,
        etHost: TextInputEditText,
    ) {
        tvBsmHeadroom.text = snapshot.hostMetrics.formatSummary()
        if (!snapshot.ok) {
            tvBsmStatus.text = "BSM error: ${snapshot.error ?: "rejected"} [${snapshot.provenance}]"
            renderBsmRegions(emptyList(), store, identity, etHost)
            return
        }
        val wanLabel = if (snapshot.wanReady) "WAN ready" else "LAN only"
        tvBsmStatus.text = "${snapshot.regions.size} region(s) • $wanLabel • tunnels=${snapshot.tunnelsActive} [${snapshot.provenance}]"
        renderBsmRegions(snapshot.regions, store, identity, etHost)
    }

    private fun renderBsmRegions(
        regions: List<BsmRegionState>,
        store: PersistentNodeStore,
        identity: DeviceIdentity,
        etHost: TextInputEditText,
    ) {
        bsmRegionsContainer.removeAllViews()
        if (regions.isEmpty()) {
            val emptyView = TextView(this).apply {
                text = getString(R.string.bsm_regions_empty)
            }
            bsmRegionsContainer.addView(emptyView)
            return
        }
        val density = resources.displayMetrics.density
        val padPx = (6 * density).toInt()
        val gapPx = (4 * density).toInt()

        for (region in regions) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, padPx, 0, padPx)
            }
            val playersText = region.players?.toString() ?: "?"
            val info = TextView(this).apply {
                text = "${region.displayName} (${region.regionId}) • ${region.state} • players: $playersText [${region.provenance}]"
            }
            row.addView(info)

            val buttonsRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = gapPx }
            }

            fun addActionButton(labelRes: Int, isDestructive: Boolean, onClick: () -> Unit) {
                val btn = MaterialButton(
                    this,
                    null,
                    com.google.android.material.R.attr.materialButtonOutlinedStyle,
                ).apply {
                    text = getString(labelRes)
                    isAllCaps = false
                    if (isDestructive) {
                        setTextColor(0xFFB91C1C.toInt())
                    }
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                        marginEnd = gapPx
                    }
                    setOnClickListener { onClick() }
                }
                buttonsRow.addView(btn)
            }

            addActionButton(R.string.bsm_action_wake, isDestructive = false) {
                val target = resolveBsmTarget(store, etHost) ?: return@addActionButton
                runBsmRegionAction(target, identity, region, BsmAction.WAKE)
            }
            addActionButton(R.string.bsm_action_restart, isDestructive = false) {
                val target = resolveBsmTarget(store, etHost) ?: return@addActionButton
                AlertDialog.Builder(this)
                    .setTitle(R.string.bsm_confirm_restart_title)
                    .setMessage(getString(R.string.bsm_confirm_restart_message, region.displayName, region.regionId))
                    .setPositiveButton(R.string.bsm_action_restart) { _, _ ->
                        runBsmRegionAction(target, identity, region, BsmAction.RESTART, confirmed = true)
                    }
                    .setNegativeButton(R.string.bsm_confirm_cancel, null)
                    .show()
            }
            addActionButton(R.string.bsm_action_stop, isDestructive = true) {
                val target = resolveBsmTarget(store, etHost) ?: return@addActionButton
                AlertDialog.Builder(this)
                    .setTitle(R.string.bsm_confirm_stop_title)
                    .setMessage(getString(R.string.bsm_confirm_stop_message, region.displayName, region.regionId))
                    .setPositiveButton(R.string.bsm_action_stop) { _, _ ->
                        runBsmRegionAction(target, identity, region, BsmAction.STOP, confirmed = true)
                    }
                    .setNegativeButton(R.string.bsm_confirm_cancel, null)
                    .show()
            }

            row.addView(buttonsRow)
            bsmRegionsContainer.addView(row)
        }
    }

    private fun runBsmRegionAction(
        target: BsmTarget,
        identity: DeviceIdentity,
        region: BsmRegionState,
        action: BsmAction,
        confirmed: Boolean = false,
    ) {
        tvBsmStatus.text = getString(R.string.bsm_loading_action, action.wireValue, region.regionId)
        Thread {
            val outcome = try {
                val client = createBsmClient(target, identity)
                Result.success(client.regionAction(region.regionId, action, target.peerId, confirmed = confirmed))
            } catch (e: Exception) {
                Result.failure(e)
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                outcome.onSuccess { res ->
                    val msg = if (res.ok) {
                        "${region.regionId}: ${res.status} — ${res.message} [${res.provenance}]"
                    } else {
                        "${region.regionId}: rejected — ${res.error ?: res.message} [${res.provenance}]"
                    }
                    tvBsmStatus.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    val detail = PrivacySanitizer.sanitizeString(err.message ?: "error")
                    val msg = "BSM ${action.wireValue} failed: $detail"
                    tvBsmStatus.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }

    private fun runBsmEstop(target: BsmTarget, identity: DeviceIdentity) {
        btnBsmEstop.isEnabled = false
        tvBsmStatus.text = getString(R.string.bsm_loading_estop)
        Thread {
            val outcome = try {
                val client = createBsmClient(target, identity)
                Result.success(client.estop(confirmed = true, reason = "operator estop from android"))
            } catch (e: Exception) {
                Result.failure(e)
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                btnBsmEstop.isEnabled = true
                outcome.onSuccess { res ->
                    val msg = if (res.ok) {
                        "ESTOP ${res.status}: ${res.message} [${res.provenance}]"
                    } else {
                        "ESTOP rejected: ${res.error ?: res.message} [${res.provenance}]"
                    }
                    tvBsmStatus.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }.onFailure { err ->
                    val detail = PrivacySanitizer.sanitizeString(err.message ?: "error")
                    val msg = "ESTOP failed: $detail"
                    tvBsmStatus.text = msg
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }

    private fun isPrivateLanHost(host: String): Boolean {
        val h = host.trim().trimStart('[').trimEnd(']').lowercase()
        if (h == "localhost" || h == "::1" || h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.")) {
            return true
        }
        if (h.startsWith("fe80:") || ((h.startsWith("fc") || h.startsWith("fd")) && h.contains(':'))) {
            return true
        }
        val parts = h.split('.')
        if (parts.size == 4 && parts[0] == "172") {
            val second = parts[1].toIntOrNull()
            if (second != null && second in 16..31) {
                return true
            }
        }
        return false
    }

    private fun extractHostOnly(rawEndpoint: String): String {
        val trimmed = rawEndpoint.trim()
        if (trimmed.isEmpty()) return ""
        if (trimmed.startsWith('[')) {
            val close = trimmed.indexOf(']')
            return if (close > 1) trimmed.substring(1, close) else ""
        }
        val firstColon = trimmed.indexOf(':')
        val lastColon = trimmed.lastIndexOf(':')
        return if (firstColon > 0 && firstColon == lastColon) {
            trimmed.substring(0, lastColon).trim()
        } else {
            trimmed
        }
    }

    private fun startRigmeshVpnService(host: String, port: Int, useTls: Boolean) {
        synchronized(vpnStatusHistory) {
            vpnStatusHistory.clear()
        }
        val intent = Intent(this, RigmeshVpnService::class.java).apply {
            action = RigmeshVpnService.ACTION_START
            putExtra(RigmeshVpnService.EXTRA_HOST, host)
            putExtra(RigmeshVpnService.EXTRA_PORT, port)
            putExtra(RigmeshVpnService.EXTRA_USE_TLS, useTls)
            putExtra(
                RigmeshVpnService.EXTRA_PROFILE,
                (if (useTls) TrafficProfile.PublicWifi else TrafficProfile.DirectLan).wireName,
            )
            putExtra(RigmeshVpnService.EXTRA_EXIT_PEER_ID, "paired-host")
            putExtra(RigmeshVpnService.EXTRA_SCOPED_TEST_ONLY, true)
        }
        startService(intent)
        refreshNetworkUi("Starting scoped Android VPN (route 93.184.216.34/32)...")
    }

    private fun stopSocksProxyOnly() {
        val socks = activeSocksServer
        val client = activeProxyTunnelClient
        activeSocksServer = null
        activeProxyTunnelClient = null
        runCatching { socks?.close() }
        runCatching { client?.close() }
    }

    private fun stopLanForwardOnly() {
        val fwd: LocalTcpForwardServer?
        val client: NetworkTunnelClient?
        synchronized(lanForwardLock) {
            lanForwardGeneration.incrementAndGet()
            fwd = activeLanForwardServer
            client = activeLanForwardTunnelClient
            activeLanForwardServer = null
            activeLanForwardTunnelClient = null
        }
        runCatching { fwd?.close() }
        runCatching { client?.close() }
    }

    private fun stopNetworkSessions() {
        stopSocksProxyOnly()
        stopLanForwardOnly()
        runCatching {
            val stopIntent = Intent(this, RigmeshVpnService::class.java).apply {
                action = RigmeshVpnService.ACTION_STOP
            }
            startService(stopIntent)
        }
    }

    private fun refreshNetworkUi(statusOverride: String?) {
        if (!::tvNetStatus.isInitialized || !::btnToggleSocksProxy.isInitialized || !::btnToggleVpn.isInitialized) {
            return
        }
        val socksRunning = activeSocksServer != null
        val socksConnected = activeProxyTunnelClient?.isConnected() == true
        val lanForwardRunning = activeLanForwardServer != null
        val lanForwardConnected = activeLanForwardTunnelClient?.isConnected() == true
        val vpnRunning = RigmeshVpnService.activeInstance?.currentState()?.running == true
        btnToggleSocksProxy.text = getString(
            if (socksRunning) R.string.net_btn_socks_stop else R.string.net_btn_socks_start,
        )
        btnToggleVpn.text = getString(
            if (vpnRunning) R.string.net_btn_vpn_stop else R.string.net_btn_vpn_start,
        )
        if (::btnToggleLanForward.isInitialized) {
            btnToggleLanForward.text = getString(
                if (lanForwardRunning) R.string.net_btn_lan_forward_stop else R.string.net_btn_lan_forward_start,
            )
        }
        if (statusOverride != null) {
            val notes = buildString {
                if (socksRunning && !socksConnected) {
                    append("\n(Note: SOCKS5 tunnel dropped — tap Stop then Start to reconnect.)")
                }
                if (lanForwardRunning && !lanForwardConnected) {
                    append("\n(Note: LAN forward tunnel dropped — tap Stop then Start to reconnect.)")
                }
            }
            tvNetStatus.text = statusOverride + notes
        }
    }

    private fun buildIpv4TcpPacket(srcIp: String, dstIp: String, srcPort: Int, dstPort: Int): ByteArray {
        val pkt = ByteArray(40)
        pkt[0] = 0x45.toByte() // IPv4, IHL=5 (20 bytes)
        pkt[2] = 0x00.toByte()
        pkt[3] = 40.toByte()
        pkt[8] = 64.toByte() // TTL
        pkt[9] = 6.toByte() // TCP
        val src = InetAddress.getByName(srcIp).address
        val dst = InetAddress.getByName(dstIp).address
        System.arraycopy(src, 0, pkt, 12, 4)
        System.arraycopy(dst, 0, pkt, 16, 4)
        pkt[20] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        pkt[32] = 0x50.toByte() // TCP data offset 5 (20 bytes)
        pkt[33] = 0x02.toByte() // SYN
        pkt[34] = 0xFF.toByte()
        pkt[35] = 0xFF.toByte()
        return pkt
    }

    private fun socks5Probe(port: Int, host: String, targetPort: Int, httpHead: Boolean): Pair<Byte, String> {
        Socket().use { sock ->
            sock.soTimeout = 5_000
            sock.connect(InetSocketAddress("127.0.0.1", port), 3_000)
            val inp = sock.getInputStream()
            val out = sock.getOutputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val methodResp = ByteArray(2)
            var pos = 0
            while (pos < 2) {
                val n = inp.read(methodResp, pos, 2 - pos)
                if (n < 0) return (-1).toByte() to "EOF greeting"
                pos += n
            }
            if (methodResp[0] != 0x05.toByte() || methodResp[1] != 0x00.toByte()) {
                return (-1).toByte() to "Auth rejected"
            }

            val req = ByteArrayOutputStream()
            req.write(0x05)
            req.write(0x01)
            req.write(0x00)
            val ipLiteral = host.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))
            if (ipLiteral) {
                req.write(Socks5Codec.ATYP_IPV4.toInt())
                req.write(InetAddress.getByName(host).address)
            } else {
                val domainBytes = host.toByteArray(StandardCharsets.US_ASCII)
                req.write(Socks5Codec.ATYP_DOMAIN.toInt())
                req.write(domainBytes.size)
                req.write(domainBytes)
            }
            req.write((targetPort ushr 8) and 0xFF)
            req.write(targetPort and 0xFF)
            out.write(req.toByteArray())
            out.flush()

            val replyHead = ByteArray(10)
            var rpos = 0
            while (rpos < 10) {
                val n = inp.read(replyHead, rpos, 10 - rpos)
                if (n < 0) return (-1).toByte() to "EOF reply"
                rpos += n
            }
            val code = replyHead[1]
            if (code != Socks5Codec.REPLY_SUCCEEDED || !httpHead) {
                return code to "reply=0x${(code.toInt() and 0xFF).toString(16)}"
            }
            val httpReq = "HEAD / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n"
                .toByteArray(StandardCharsets.US_ASCII)
            out.write(httpReq)
            out.flush()
            val buf = ByteArray(256)
            val n = inp.read(buf)
            val firstLine = if (n > 0) {
                String(buf, 0, n, StandardCharsets.US_ASCII).lineSequence().firstOrNull().orEmpty().trim()
            } else {
                "empty response"
            }
            return code to PrivacySanitizer.sanitizeString(firstLine.take(60))
        }
    }

    private fun startBluetoothTransportTestFlow() {
        val panActive = BluetoothRfcommTransport.isBluetoothPanActive(this)
        val panLabel = if (panActive) {
            "active (${NetworkPathKind.BluetoothPan.wireName})"
        } else {
            "inactive"
        }
        val pairedPeers = BluetoothRfcommTransport.listPairedPeers(this)
        if (pairedPeers.isEmpty()) {
            val msg = "BT-PAN: $panLabel | No paired Bluetooth devices found (enable Bluetooth and pair a Rigmesh host in Android Settings)."
            tvNetStatus.text = msg
            Toast.makeText(this, "No paired Bluetooth devices found.", Toast.LENGTH_SHORT).show()
            return
        }

        tvNetStatus.text = "BT-PAN: $panLabel | Found ${pairedPeers.size} paired Bluetooth device(s). Select one to test RFCOMM SPP."
        val labels = pairedPeers.map { it.toSafeSummary() }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Bluetooth RFCOMM SPP Test")
            .setItems(labels) { _, which ->
                val chosen = pairedPeers[which]
                runBluetoothRfcommHandshakeTest(chosen, panLabel)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun runBluetoothRfcommHandshakeTest(peer: PairedBluetoothPeer, panLabel: String) {
        val currentTrust = nodeStore.loadTrustStore()
        if (currentTrust.allPeers().none { !it.revoked }) {
            val msg = "BT-PAN: $panLabel | Pair with a Rigmesh host before testing Bluetooth RFCOMM."
            tvNetStatus.text = msg
            Toast.makeText(this, "Pair with a Rigmesh host first.", Toast.LENGTH_SHORT).show()
            return
        }
        val identity = nodeStore.loadOrCreateIdentity()
        val safePeerName = peer.toSafeSummary()
        btnBluetoothTest.isEnabled = false
        tvNetStatus.text = "BT-PAN: $panLabel | Dialing Bluetooth RFCOMM SPP ($safePeerName)..."
        Thread {
            val report = try {
                val t0 = System.nanoTime()
                BluetoothRfcommTransport.connectTunnel(
                    context = this,
                    address = peer.address,
                    identity = identity,
                    trustStore = currentTrust,
                    profile = TrafficProfile.Bluetooth,
                ).use { client ->
                    val hsMs = (System.nanoTime() - t0) / 1_000_000.0
                    val cipher = client.activeCipherSuite()?.wireName ?: "unknown"
                    val pad = client.activePaddingBucketBytes()
                    "BT-PAN: $panLabel | BluetoothRfcomm (${NetworkPathKind.BluetoothRfcomm.wireName}) OK " +
                        "($safePeerName, cipher=$cipher, pad=${pad}B, hs=${"%.1f".format(hsMs)} ms) [measured, android]"
                }
            } catch (e: Exception) {
                val detail = PrivacySanitizer.sanitizeString(e.message ?: "error")
                "BT-PAN: $panLabel | BluetoothRfcomm (${NetworkPathKind.BluetoothRfcomm.wireName}) failed " +
                    "($safePeerName): $detail"
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                btnBluetoothTest.isEnabled = true
                tvNetStatus.text = report
            }
        }.start()
    }

    private fun runLanForwardCheck(
        identity: DeviceIdentity,
        trustStore: TrustStore,
        host: String,
        port: Int,
        useTls: Boolean,
        target: LanForwardTarget,
    ): String {
        val profile = if (useTls) TrafficProfile.PublicWifi else TrafficProfile.DirectLan
        val client = NetworkTunnelClient(identity, trustStore, profile = profile)
        return try {
            val t0 = System.nanoTime()
            client.connect(host = host, port = port, useOuterTls = useTls)
            val hsMs = (System.nanoTime() - t0) / 1_000_000.0
            val tOpen0 = System.nanoTime()
            val stream = client.openStream(
                kind = NetworkRouteKind.LanForward,
                host = target.host,
                port = target.port,
                routeId = target.routeId,
            )
            val openMs = (System.nanoTime() - tOpen0) / 1_000_000.0
            stream.close()
            "LAN forward OK (${target.displayLabel()}, cipher=${client.activeCipherSuite()?.wireName ?: "?"}, " +
                "pad=${client.activePaddingBucketBytes()}B, hs=${"%.1f".format(hsMs)} ms, " +
                "open=${"%.1f".format(openMs)} ms, TLS=$useTls) [measured, android]"
        } catch (e: SecurityException) {
            "LAN forward rejected (${target.displayLabel()}): " +
                "${PrivacySanitizer.sanitizeString(e.message ?: "policy_denied")} [measured, android]"
        } catch (e: Exception) {
            "LAN forward failed (${target.displayLabel()}): " +
                PrivacySanitizer.sanitizeString(e.message ?: "error")
        } finally {
            runCatching { client.close() }
        }
    }

    private fun runLiveNetworkSelfTest(
        identity: DeviceIdentity,
        trustStore: TrustStore,
        host: String,
        port: Int,
        useTls: Boolean,
        rawLanForwardTarget: String = "",
    ): String {
        val lines = mutableListOf<String>()
        val profile = if (useTls) TrafficProfile.PublicWifi else TrafficProfile.DirectLan
        val client = NetworkTunnelClient(identity, trustStore, profile = profile)
        var socks: LocalSocks5Server? = null
        return try {
            val t0 = System.nanoTime()
            client.connect(host = host, port = port, useOuterTls = useTls)
            val hsMs = (System.nanoTime() - t0) / 1_000_000.0
            lines.add(
                "Handshake OK (TLS=$useTls, cipher=${client.activeCipherSuite()?.wireName ?: "?"}, " +
                    "pad=${client.activePaddingBucketBytes()}B, ${"%.1f".format(hsMs)} ms)",
            )

            // 1) 76 KB loopback echo test.
            val payload = ByteArray(76 * 1024) { idx -> ((idx * 31 + 17) and 0xFF).toByte() }
            val echoStream = client.openStream(NetworkRouteKind.Loopback, routeId = "echo")
            val tEcho0 = System.nanoTime()
            echoStream.write(payload)
            val echoed = ByteArrayOutputStream(payload.size)
            while (echoed.size() < payload.size) {
                val chunk = echoStream.read(5_000L) ?: break
                echoed.write(chunk)
            }
            val echoMs = (System.nanoTime() - tEcho0) / 1_000_000.0
            echoStream.close()
            val echoBytes = echoed.toByteArray()
            val echoOk = echoBytes.contentEquals(payload)
            val mbps = if (echoMs > 0.0) ((payload.size * 8.0 * 2.0) / (echoMs / 1000.0)) / 1_000_000.0 else 0.0
            lines.add(
                if (echoOk) {
                    "Echo 76KB OK (${"%.1f".format(echoMs)} ms, ${"%.2f".format(mbps)} Mbps)"
                } else {
                    "Echo 76KB MISMATCH (got ${echoBytes.size}B)"
                },
            )

            // 2) Live directional forward-secret rekey check.
            val beforeEpoch = client.currentRekeyEpoch()
            client.triggerRekey()
            val rekeyStream = client.openStream(NetworkRouteKind.Loopback, routeId = "echo")
            val probe = "post-rekey-ok".toByteArray(StandardCharsets.US_ASCII)
            rekeyStream.write(probe)
            val probeOut = ByteArrayOutputStream()
            while (probeOut.size() < probe.size) {
                val chunk = rekeyStream.read(3_000L) ?: break
                probeOut.write(chunk)
            }
            rekeyStream.close()
            val waitDeadline = System.currentTimeMillis() + 2_000L
            while (client.currentRekeyEpoch() <= beforeEpoch && System.currentTimeMillis() < waitDeadline) {
                Thread.sleep(25L)
            }
            val afterEpoch = client.currentRekeyEpoch()
            val rekeyOk = probeOut.toByteArray().contentEquals(probe) && afterEpoch > beforeEpoch
            lines.add("Rekey: epoch $beforeEpoch -> $afterEpoch (${if (rekeyOk) "OK" else "FAILED"})")

            // 3) SOCKS5 SSRF + optional egress check.
            socks = LocalSocks5Server(client, bindHost = "127.0.0.1", bindPort = 0)
            val socksPort = socks.start()
            val (ssrfCode, ssrfDetail) = socks5Probe(socksPort, "169.254.169.254", 80, httpHead = false)
            lines.add(
                "SOCKS5 SSRF guard: " +
                    if (ssrfCode == Socks5Codec.REPLY_NOT_ALLOWED) "BLOCKED (0x02 OK)" else "UNEXPECTED ($ssrfDetail)",
            )
            val (egressCode, egressDetail) = socks5Probe(socksPort, "example.com", 80, httpHead = true)
            lines.add(
                "SOCKS5 egress: " +
                    if (egressCode == Socks5Codec.REPLY_SUCCEEDED) "OK ($egressDetail)"
                    else if (egressCode == Socks5Codec.REPLY_NOT_ALLOWED) "policy_denied (proxy disabled)"
                    else egressDetail,
            )

            // 4) Optional L3 VpnExit SSRF + public packet echo check.
            try {
                val vpnStream = client.openStream(NetworkRouteKind.VpnExit)
                val ssrfPkt = buildIpv4TcpPacket("10.88.0.2", "169.254.169.254", 50_000, 443)
                val pubPkt = buildIpv4TcpPacket("10.88.0.2", "93.184.216.34", 50_000, 443)
                vpnStream.write(VpnPacketCodec.encode(ssrfPkt, 1280))
                vpnStream.write(VpnPacketCodec.encode(pubPkt, 1280))
                val received = mutableListOf<ByteArray>()
                var carry = ByteArray(0)
                val vpnDeadline = System.currentTimeMillis() + 3_000L
                while (System.currentTimeMillis() < vpnDeadline) {
                    val remain = (vpnDeadline - System.currentTimeMillis()).coerceAtLeast(50L)
                    val chunk = vpnStream.read(minOf(remain, 500L)) ?: break
                    val (pkts, rem) = VpnPacketCodec.drain(carry + chunk, 1280)
                    carry = rem
                    received.addAll(pkts)
                    if (received.isNotEmpty() && carry.isEmpty()) break
                }
                vpnStream.close()
                val gotPub = received.any { it.contentEquals(pubPkt) }
                val gotSsrf = received.any { it.contentEquals(ssrfPkt) }
                lines.add(
                    "VpnExit: pub_echo=${if (gotPub) "OK" else "NO"}, ssrf_dropped=${if (!gotSsrf) "OK" else "LEAKED"}",
                )
            } catch (e: SecurityException) {
                lines.add("VpnExit: disabled (${PrivacySanitizer.sanitizeString(e.message ?: "denied")})")
            }

            // 5) Optional LanForward check when a target or route_id is entered in the Network card.
            if (rawLanForwardTarget.isNotBlank()) {
                val parsedTarget = try {
                    LanForwardTarget.parse(rawLanForwardTarget)
                } catch (e: IllegalArgumentException) {
                    lines.add("LanForward: invalid target (${PrivacySanitizer.sanitizeString(e.message ?: "invalid")})")
                    null
                }
                if (parsedTarget != null) {
                    try {
                        val tLf0 = System.nanoTime()
                        val lfStream = client.openStream(
                            kind = NetworkRouteKind.LanForward,
                            host = parsedTarget.host,
                            port = parsedTarget.port,
                            routeId = parsedTarget.routeId,
                        )
                        val lfMs = (System.nanoTime() - tLf0) / 1_000_000.0
                        lfStream.close()
                        lines.add("LanForward (${parsedTarget.displayLabel()}): OK (${"%.1f".format(lfMs)} ms)")
                    } catch (e: SecurityException) {
                        lines.add(
                            "LanForward (${parsedTarget.displayLabel()}): rejected (${PrivacySanitizer.sanitizeString(e.message ?: "denied")})",
                        )
                    } catch (e: Exception) {
                        lines.add(
                            "LanForward (${parsedTarget.displayLabel()}): failed (${PrivacySanitizer.sanitizeString(e.message ?: "error")})",
                        )
                    }
                }
            }

            lines.add("Provenance: measured [android]")
            lines.joinToString("\n")
        } catch (e: Exception) {
            lines.add("FAILED: ${PrivacySanitizer.sanitizeString(e.message ?: "error")}")
            lines.joinToString("\n")
        } finally {
            runCatching { socks?.close() }
            runCatching { client.close() }
        }
    }

    private fun cancelAutoReconnect() {
        val pending = autoReconnectRunnable
        if (pending != null) {
            mainHandler.removeCallbacks(pending)
            autoReconnectRunnable = null
        }
    }

    private fun refreshAutomationUi(store: PersistentNodeStore, status: HostNodeStatus) {
        if (!::tvDiscoveryRuleValue.isInitialized || !::tvAutomationStatus.isInitialized) return
        val prefs = store.loadAppPrefs()
        val prevRestoring = restoringAutomationUi
        restoringAutomationUi = true
        try {
            val policyLabel = when (prefs.discoveryPolicy) {
                DiscoveryPolicy.OFF -> "Off (PIN window only)"
                DiscoveryPolicy.PAIRED_ONLY -> "Paired devices only"
                DiscoveryPolicy.LAN_ALL -> "All LAN devices"
            }
            tvDiscoveryRuleValue.text = "LAN discovery rule: $policyLabel (PIN window always allows pairing)."
            swAutoRefreshLan.isChecked = prefs.autoRefreshLanEndpoints
            swAutoReconnect.isChecked = prefs.autoReconnectEnabled
            swUnattendedControl.isChecked = prefs.unattendedRemoteControl
            swStartHostOnBoot.isChecked = prefs.startHostOnBoot
            if (::swKeepScreenAwake.isInitialized) {
                swKeepScreenAwake.isChecked = prefs.keepScreenAwakeWhileHosting
            }

            val trust = store.loadTrustStore()
            val targetLabel = if (prefs.autoReconnectPeerId.isNotBlank()) {
                val peer = trust.get(prefs.autoReconnectPeerId)
                peer?.label ?: prefs.autoReconnectPeerId.take(12)
            } else {
                "Last Connected"
            }
            btnSelectReconnectTarget.text = "Reconnect Target: $targetLabel"

            val unattendedText = when {
                status.unattendedControlActive && RigmeshInputAccessibilityService.isEnabled ->
                    "Unattended touch host LIVE on UDP :${RigmeshHostStreamService.HOST_UDP_PORT}"
                status.unattendedControlActive ->
                    "UDP :${RigmeshHostStreamService.HOST_UDP_PORT} active — enable Accessibility for touch"
                prefs.unattendedRemoteControl && RigmeshHostStreamService.isSharing ->
                    "Screen share holds UDP :${RigmeshHostStreamService.HOST_UDP_PORT} (resumes after stop)"
                prefs.unattendedRemoteControl ->
                    "Unattended touch armed (pair a PC to bind UDP :${RigmeshHostStreamService.HOST_UDP_PORT})"
                else ->
                    "Unattended touch host OFF"
            }
            val nowUnix = System.currentTimeMillis() / 1000L
            val leaseRem = (status.remoteKeepAwakeUntilUnix - nowUnix).coerceAtLeast(0L)
            val estopped = prefs.agentEmergencyStopped || status.agentEmergencyStopped
            val awakeNote = when {
                RigmeshHostStreamService.isSharing && RigmeshHostStreamService.powerLockState.screenLockHeld ->
                    "Screen keep-awake ON (screen share)"
                estopped && prefs.keepScreenAwakeWhileHosting ->
                    "Screen keep-awake paused (Emergency Stop)"
                status.screenAwakeHeld && leaseRem > 0L ->
                    "Screen keep-awake ON (remote lease ${leaseRem}s)"
                status.screenAwakeHeld ->
                    "Screen keep-awake ON (hosting)"
                prefs.keepScreenAwakeWhileHosting ->
                    "Screen keep-awake armed (activates while hosting)"
                else ->
                    "Screen keep-awake OFF"
            }
            tvAutomationStatus.text = "$unattendedText • $awakeNote • On stock Android, screen video sharing still requires a one-time MediaProjection prompt per capture session."
            updateKeepScreenOnFlag()

            if (::tvAiAutonomyValue.isInitialized) {
                val tierLabel = when (prefs.aiAutonomyTier) {
                    AiAutonomyTier.OFF -> "Off (Emergency Stop always allowed)"
                    AiAutonomyTier.OBSERVE -> "Observe (read-only screen, UI tree, files)"
                    AiAutonomyTier.OPERATOR -> "Operator (tap/drag/type/nav, apps, files)"
                    AiAutonomyTier.FULL -> "Full (all operator capabilities)"
                }
                tvAiAutonomyValue.text = "AI autonomy tier: $tierLabel"
                swAgentUiTree.isChecked = prefs.agentUiTreeEnabled
                swAgentClipboard.isChecked = prefs.agentAllowClipboard
                btnAgentEstop.text = if (prefs.agentEmergencyStopped) {
                    "Resume AI (Clear Emergency Stop)"
                } else {
                    "Pause AI (Emergency Stop)"
                }
                val a11yText = if (RigmeshInputAccessibilityService.isEnabled) "Accessibility READY" else "Accessibility OFF"
                val stopText = if (prefs.agentEmergencyStopped) " • EMERGENCY STOPPED" else ""
                val svcText = if (prefs.aiAutonomyTier != AiAutonomyTier.OFF) "TCP :${if (status.workerPort > 0) status.workerPort else RigmeshNodeService.DEFAULT_SERVICE_PORT}" else "idle"
                tvAgentControlStatus.text = "AI ${prefs.aiAutonomyTier.wireValue.uppercase()} ($svcText) • $a11yText$stopText • API 30+ Accessibility screenshots require Observe+."
            }
        } finally {
            restoringAutomationUi = prevRestoring
        }
    }

    private fun updateKeepScreenOnFlag() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            runOnUiThread { updateKeepScreenOnFlag() }
            return
        }
        if (isFinishing || isDestroyed) return
        val prefs = if (::nodeStore.isInitialized) nodeStore.loadAppPrefs() else null
        val status = RigmeshNodeService.currentStatus
        val estopped = (prefs?.agentEmergencyStopped == true) || status.agentEmergencyStopped
        val anyHostActive = status.workerEnabled ||
            status.screenShareActive ||
            status.unattendedControlActive ||
            (prefs?.aiAutonomyTier ?: status.aiAutonomyTier) != AiAutonomyTier.OFF
        val keepOn = isFullscreen ||
            activeStreamClient != null ||
            RigmeshHostStreamService.isSharing ||
            (!estopped && status.screenAwakeHeld) ||
            (prefs?.keepScreenAwakeWhileHosting == true && RigmeshNodeService.isRunning && anyHostActive && !estopped)
        if (keepOn) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    private fun applyAgentPrefsToService(startIfNeeded: Boolean) {
        if (RigmeshNodeService.isRunning || startIfNeeded) {
            try {
                ContextCompat.startForegroundService(
                    this,
                    Intent(this, RigmeshNodeService::class.java).apply {
                        action = RigmeshNodeService.ACTION_APPLY_PREFS
                    },
                )
            } catch (_: Exception) {
            }
        }
    }

    override fun onDestroy() {
        cancelAutoReconnect()
        RigmeshHostStreamService.onStateChanged = null
        RigmeshVpnService.onStateChanged = null
        RigmeshNodeService.stateListener = null
        RigmeshNodeService.onPeerPairedListener = null
        stopPairingUiTicker()
        updatePollFuture?.cancel(true)
        updatePollFuture = null
        disconnectRemoteSession()
        stopNetworkSessions()
        hidSendExecutor.shutdownNow()
        feedbackExecutor.shutdownNow()
        super.onDestroy()
    }
}
