package org.valgorithms.rigmesh.ui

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
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.MotionEvent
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
import org.valgorithms.rigmesh.peripherals.PeripheralRemoteClient
import org.valgorithms.rigmesh.peripherals.TouchGamepadMapper
import org.valgorithms.rigmesh.policy.MobileSharePolicy
import org.valgorithms.rigmesh.protocol.PrivacySanitizer
import org.valgorithms.rigmesh.security.DeviceIdentity
import org.valgorithms.rigmesh.security.PairingManager
import org.valgorithms.rigmesh.security.PersistentNodeStore
import org.valgorithms.rigmesh.security.TrustStore
import org.valgorithms.rigmesh.service.RigmeshHostStreamService
import org.valgorithms.rigmesh.service.RigmeshInputAccessibilityService
import org.valgorithms.rigmesh.service.RigmeshNodeService
import org.valgorithms.rigmesh.stream.AnnexBParser
import org.valgorithms.rigmesh.stream.EncodedMediaFrame
import org.valgorithms.rigmesh.stream.HardwareVideoDecoder
import org.valgorithms.rigmesh.stream.ImaAdpcmAudioPlayer
import org.valgorithms.rigmesh.stream.MediaTrack
import org.valgorithms.rigmesh.stream.ReceiverFeedbackStats
import org.valgorithms.rigmesh.stream.StreamReceiverClient
import org.valgorithms.rigmesh.stream.TouchGestureClassifier
import org.valgorithms.rigmesh.stream.TouchTapAction
import org.valgorithms.rigmesh.stream.VideoScaleMode
import org.valgorithms.rigmesh.stream.VideoViewportLayout
import org.valgorithms.rigmesh.updater.ApkReleaseInfo
import org.valgorithms.rigmesh.updater.AutoUpdateCoordinator
import org.valgorithms.rigmesh.updater.GitHubApkUpdater
import org.valgorithms.rigmesh.vgpu.AndroidPoolClient
import org.valgorithms.rigmesh.wan.AndroidUdpTransportClient
import org.valgorithms.rigmesh.wan.DiscoveredLanPeer
import org.valgorithms.rigmesh.wan.LanPairingClient
import org.valgorithms.rigmesh.wan.LanPairingCrypto
import org.valgorithms.rigmesh.wan.WanInviteClient
import java.io.File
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
    @Volatile private var activePeripheralClient: PeripheralRemoteClient? = null
    @Volatile private var activeStreamClient: StreamReceiverClient? = null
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

    private lateinit var mainScrollView: ScrollView
    private lateinit var inlineVideoSlot: FrameLayout
    private lateinit var videoViewportFrame: FrameLayout
    private lateinit var surfaceStreamVideo: SurfaceView
    private lateinit var tvVideoStats: TextView
    private lateinit var fullscreenOverlay: FrameLayout
    private lateinit var fullscreenVideoSlot: FrameLayout
    private lateinit var fullscreenHudBar: HorizontalScrollView
    private lateinit var btnShowHud: Button
    private lateinit var btnScaleFullscreen: Button
    private lateinit var tvPhoneHostStatus: TextView
    private lateinit var btnTogglePhoneShare: Button
    private lateinit var tvBsmStatus: TextView
    private lateinit var tvBsmHeadroom: TextView
    private lateinit var btnBsmRefresh: Button
    private lateinit var btnBsmStreamView: Button
    private lateinit var bsmRegionsContainer: LinearLayout
    private lateinit var btnBsmEstop: Button
    private lateinit var nodeStore: PersistentNodeStore
    private lateinit var tvUpdateView: TextView
    private lateinit var swAutoUpdateView: SwitchMaterial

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

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        onBackPressedDispatcher.addCallback(this, backPressedCallback)

        val tvLanPairStatus = findViewById<TextView>(R.id.tvLanPairStatus)
        val btnScanLan = findViewById<Button>(R.id.btnScanLan)
        val btnSwitchHost = findViewById<Button>(R.id.btnSwitchHost)
        val tvHardware = findViewById<TextView>(R.id.tvHardwareStatus)
        val tvPool = findViewById<TextView>(R.id.tvPoolStatus)
        val tvStream = findViewById<TextView>(R.id.tvStreamStatus)
        val tvUpdate = findViewById<TextView>(R.id.tvUpdateStatus)
        tvUpdateView = tvUpdate
        swAutoUpdateView = findViewById(R.id.swAutoUpdate)
        val btnCopyOffer = findViewById<Button>(R.id.btnCopyOffer)
        val swWorker = findViewById<SwitchMaterial>(R.id.swShareWorker)
        val etHost = findViewById<TextInputEditText>(R.id.etHostAddress)
        val etInvite = findViewById<TextInputEditText>(R.id.etInviteCode)
        val btnOffload = findViewById<Button>(R.id.btnOffloadTest)
        val btnRedeemInvite = findViewById<Button>(R.id.btnRedeemInvite)
        val btnConnectStream = findViewById<Button>(R.id.btnConnectStream)
        mainScrollView = findViewById(R.id.mainScrollView)
        inlineVideoSlot = findViewById(R.id.inlineVideoSlot)
        videoViewportFrame = findViewById(R.id.videoViewportFrame)
        surfaceStreamVideo = findViewById(R.id.surfaceStreamVideo)
        tvVideoStats = findViewById(R.id.tvVideoStats)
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
        val btnUpdate = findViewById<Button>(R.id.btnCheckUpdate)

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
        swAutoUpdateView.isChecked = store.loadAutoUpdateEnabled()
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

        refreshPairedUi(store, tvLanPairStatus, tvPool, btnSwitchHost, etHost, overwriteHostField = false)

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
                runOnUiThread {
                    btnScanLan.isEnabled = true
                    if (isFinishing || isDestroyed) return@runOnUiThread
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
                scopes = setOf("observe", "compute", "stream_view", "input_pointer", "input_gamepad"),
            )
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Rigmesh Pairing Offer", offer.toString()))
            val msg = "Copied pairing offer (${identity.peerId.take(14)}) to clipboard."
            tvHardware.text = msg
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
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

        btnConnectStream.setOnClickListener {
            val target = etHost.text?.toString()?.trim().orEmpty()
            if (target.isEmpty() || !target.contains(':')) {
                val msg = "Enter a paired host:port before connecting."
                tvStream.text = msg
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val currentTrust = store.loadTrustStore()
            if (currentTrust.allPeers().isEmpty()) {
                val msg = "Import a WAN invite or pair before connecting."
                tvStream.text = msg
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val host = target.substringBeforeLast(':')
            val port = target.substringAfterLast(':').toIntOrNull()
            if (port == null || port !in 1..65535) {
                val msg = "Invalid port in $target."
                tvStream.text = msg
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            tvStream.text = "Connecting encrypted UDP stream & input..."
            tvVideoStats.text = "Connecting live video stream..."
            Thread {
                val outcome = try {
                    disconnectRemoteSession()
                    val udp = AndroidUdpTransportClient(host, port, identity, currentTrust)
                    val rttMs = udp.probeRttMs()
                    udp.connect()
                    val stream = StreamReceiverClient(udpClient = udp)
                    val peripherals = PeripheralRemoteClient(udpClient = udp)
                    val isLan = isPrivateLanHost(host)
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
                        maxFragmentPayload = if (isLan) 1400 else 1170,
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
                    peripherals.acquireLease(listOf("input_pointer", "input_gamepad"))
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
                    activePeripheralClient = peripherals
                    activeStreamSessionId = sessionId.takeIf { it.isNotEmpty() }

                    attachVideoDecoderIfReady(activeSurface, width, height, mime)
                    if (sessionId.isNotEmpty()) {
                        stream.onIdrNeeded = {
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
                        feedbackFuture = feedbackExecutor.scheduleAtFixedRate({
                            val activeStream = activeStreamClient ?: return@scheduleAtFixedRate
                            val activeSid = activeStreamSessionId ?: return@scheduleAtFixedRate
                            try {
                                val needsIdr = activeStream.reassembler.consumeIdrRecoveryFlag()
                                val lossRatio = if (needsIdr) 0.05 else 0.0
                                activeStream.sendFeedback(
                                    ReceiverFeedbackStats(
                                        sessionId = activeSid,
                                        rttMs = rttMs,
                                        lossRatio = lossRatio,
                                        jitterMs = 0.0,
                                        decodeQueueDepth = 0,
                                        requestIdr = needsIdr,
                                    )
                                )
                            } catch (_: Exception) {
                            }
                        }, 2L, 2L, TimeUnit.SECONDS)
                    }

                    val modeText = if (isLive) "LIVE" else "DRY-RUN: $driver"
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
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
                        tvStream.text = msg
                        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                    }.onFailure { err ->
                        tvVideoStats.text = "Video idle — connect failed"
                        val msg = "Stream connect failed: ${err.message ?: "error"}"
                        tvStream.text = msg
                        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                    }
                }
            }.start()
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

        fun attachTouchpadListener(targetView: View) {
            var activePointerId = MotionEvent.INVALID_POINTER_ID
            var maxPointerCount = 0
            var lastX = 0f
            var lastY = 0f
            var remX = 0f
            var remY = 0f
            var movedTotal = 0f
            var downTimeMs = 0L
            targetView.setOnTouchListener { v, ev ->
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
                        activePointerId = ev.getPointerId(0)
                        maxPointerCount = 1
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
                        if (ev.pointerCount > maxPointerCount) {
                            maxPointerCount = ev.pointerCount
                        }
                        true
                    }
                    MotionEvent.ACTION_MOVE -> {
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                        if (ev.pointerCount == 1) {
                            val idx = ev.findPointerIndex(activePointerId)
                            if (idx < 0) {
                                activePointerId = ev.getPointerId(0)
                                lastX = ev.getX(0)
                                lastY = ev.getY(0)
                                return@setOnTouchListener true
                            }
                            val stepX = ev.getX(idx) - lastX
                            val stepY = ev.getY(idx) - lastY
                            lastX = ev.getX(idx)
                            lastY = ev.getY(idx)
                            movedTotal += hypot(stepX.toDouble(), stepY.toDouble()).toFloat()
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
                        } else {
                            val idx = ev.findPointerIndex(activePointerId)
                            if (idx >= 0) {
                                val stepX = ev.getX(idx) - lastX
                                val stepY = ev.getY(idx) - lastY
                                lastX = ev.getX(idx)
                                lastY = ev.getY(idx)
                                movedTotal += hypot(stepX.toDouble(), stepY.toDouble()).toFloat()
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
                        true
                    }
                    MotionEvent.ACTION_CANCEL -> {
                        v.parent?.requestDisallowInterceptTouchEvent(false)
                        activePointerId = MotionEvent.INVALID_POINTER_ID
                        maxPointerCount = 0
                        true
                    }
                    else -> false
                }
            }
        }
        attachTouchpadListener(viewTouchpad)
        attachTouchpadListener(videoViewportFrame)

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
            tvStream.text = "Sending release-all and closing remote session..."
            tvVideoStats.text = "Video idle — tap Connect Stream & Input"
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
        startService(Intent(this, RigmeshNodeService::class.java).apply { action = RigmeshNodeService.ACTION_STOP })
        startService(Intent(this, RigmeshNodeService::class.java).apply { action = RigmeshNodeService.ACTION_START })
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
            surfaceStreamVideo.post(apply)
        } else {
            apply()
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

        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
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
        if (activeStreamClient == null) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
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
        activeStreamSessionId = null
        activeUdpClient = null
        activeUdpEndpoint = null
        hostHidLive = false
        hostHidDriver = ""
        sentHidEvents.set(0L)
        decodedVideoFrames.set(0L)
        runOnUiThread {
            if (!isFullscreen && !isFinishing && !isDestroyed) {
                window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            }
            if (!isFinishing && !isDestroyed) {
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
            "Sharing phone screen on UDP :${RigmeshHostStreamService.HOST_UDP_PORT} • $touchLabel"
        } else {
            val touchLabel = if (touchEnabled) "Accessibility enabled" else "Accessibility OFF (observe-only until enabled)"
            "Phone screen sharing is OFF • $touchLabel"
        }
    }

    override fun onResume() {
        super.onResume()
        refreshPhoneHostUi(null)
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
        val udp = activeUdpClient
        return if (udp != null && udp.isConnected && activeUdpEndpoint == target.endpoint) {
            BsmOperatorClient.fromUdp(udp)
        } else {
            BsmOperatorClient.fromTcp(AndroidPoolClient(identity, target.trustStore), target.host, target.port)
        }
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
                runBsmRegionAction(target, identity, region, BsmAction.RESTART)
            }
            addActionButton(R.string.bsm_action_stop, isDestructive = true) {
                val target = resolveBsmTarget(store, etHost) ?: return@addActionButton
                AlertDialog.Builder(this)
                    .setTitle(R.string.bsm_confirm_stop_title)
                    .setMessage(getString(R.string.bsm_confirm_stop_message, region.displayName, region.regionId))
                    .setPositiveButton(R.string.bsm_action_stop) { _, _ ->
                        runBsmRegionAction(target, identity, region, BsmAction.STOP)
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
    ) {
        tvBsmStatus.text = getString(R.string.bsm_loading_action, action.wireValue, region.regionId)
        Thread {
            val outcome = try {
                val client = createBsmClient(target, identity)
                Result.success(client.regionAction(region.regionId, action, target.peerId))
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
                Result.success(client.estop())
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

    override fun onDestroy() {
        RigmeshHostStreamService.onStateChanged = null
        updatePollFuture?.cancel(true)
        updatePollFuture = null
        disconnectRemoteSession()
        hidSendExecutor.shutdownNow()
        feedbackExecutor.shutdownNow()
        super.onDestroy()
    }
}
