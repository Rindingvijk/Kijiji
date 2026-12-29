package org.kijiji.community.security

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.EnumMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Tier-1 Pure-FOSS CameraX + ZXing QR Scanner Activity (`ADR-0002` Sprint J Addendum,
 * `SEC-SJ-02`, `DC-SJ-02`).
 *
 * Security & UX invariants:
 * - Strictly non-exported (`android:exported="false"` in `AndroidManifest.xml`).
 * - Applies `ScreenSecurityGuard.applyDefaultProtection(this)` strictly BEFORE `super.onCreate()`.
 * - Decodes strictly in-memory via CameraX `ImageAnalysis` (`STRATEGY_KEEP_ONLY_LATEST`) +
 *   ZXing `MultiFormatReader` (`BarcodeFormat.QR_CODE` ONLY), writing `0` bytes to disk/cache
 *   and emitting `0` `Log.*` calls.
 * - Immediately unbinds and releases camera hardware in `onPause()`/`onStop()`/`onDestroy()`.
 * - High-contrast `#1E1512` scrim + `#FFFFFF` guidance text, `>= 48dp` RTL-aware Close & Flash
 *   buttons with TalkBack contentDescriptions, static scan frame (reduced motion), and 1-tap
 *   `"Enter Manually"` fallback button.
 */
class QrScannerActivity : FragmentActivity() {
    companion object {
        private const val COLOR_ESPRESSO_SOLID: Int = 0xFF1E1512.toInt()
        private const val COLOR_ESPRESSO_SCRIM: Int = 0xCC1E1512.toInt()
        private const val COLOR_BUTTON_FILL: Int = 0xE62E221D.toInt()
        private const val COLOR_WHITE: Int = Color.WHITE
        private const val COLOR_SUNGOLD: Int = 0xFFF9C53D.toInt()
    }

    private lateinit var previewView: PreviewView
    private lateinit var flashButton: Button
    private lateinit var scanMode: String
    private var flashBaseLabel: String = "Flash"

    private var cameraProvider: ProcessCameraProvider? = null
    private var activeCamera: Camera? = null
    private var torchEnabled: Boolean = false
    private val resultDelivered = AtomicBoolean(false)

    private val analysisExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "kijiji-qr-analysis").apply { isDaemon = true }
    }

    private val qrReader: MultiFormatReader = MultiFormatReader().apply {
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
        hints[DecodeHintType.POSSIBLE_FORMATS] = listOf(BarcodeFormat.QR_CODE)
        setHints(hints)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // SEC-SJ-02: Enforce FLAG_SECURE + API 33+ recents screenshot block strictly BEFORE super.onCreate().
        ScreenSecurityGuard.applyDefaultProtection(this)
        super.onCreate(savedInstanceState)

        val requestedMode = intent.getStringExtra(QrScannerBridge.EXTRA_SCAN_MODE)
        if (!QrScannerBridge.isValidMode(requestedMode) || requestedMode == null) {
            finishWithError(QrScannerBridge.ERROR_QR_PAYLOAD_REJECTED)
            return
        }
        scanMode = requestedMode

        val hasPermission = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (!hasPermission) {
            finishWithError(QrScannerBridge.ERROR_CAMERA_PERMISSION_DENIED)
            return
        }

        val titleText = sanitizeUiLabel(
            intent.getStringExtra(QrScannerBridge.EXTRA_TITLE),
            defaultTitleForMode(scanMode),
        )
        val hintText = sanitizeUiLabel(
            intent.getStringExtra(QrScannerBridge.EXTRA_HINT),
            "Point your camera at a QR code",
        )
        val manualLabel = sanitizeUiLabel(
            intent.getStringExtra(QrScannerBridge.EXTRA_MANUAL_LABEL),
            "Enter Manually",
        )
        val closeLabel = sanitizeUiLabel(
            intent.getStringExtra(QrScannerBridge.EXTRA_CLOSE_LABEL),
            "Close",
        )
        val flashLabel = sanitizeUiLabel(
            intent.getStringExtra(QrScannerBridge.EXTRA_FLASH_LABEL),
            "Flash",
        )
        flashBaseLabel = flashLabel

        setContentView(buildScannerLayout(titleText, hintText, manualLabel, closeLabel, flashLabel))
    }

    override fun onResume() {
        super.onResume()
        if (!resultDelivered.get()) {
            startCamera()
        }
    }

    override fun onPause() {
        releaseCamera()
        super.onPause()
    }

    override fun onStop() {
        releaseCamera()
        super.onStop()
    }

    override fun onDestroy() {
        releaseCamera()
        analysisExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun buildScannerLayout(
        titleText: String,
        hintText: String,
        manualLabel: String,
        closeLabel: String,
        flashLabel: String,
    ): View {
        val root = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            setBackgroundColor(COLOR_ESPRESSO_SOLID)
        }

        // 1. Live camera preview using COMPATIBLE TextureView mode for clean FLAG_SECURE + overlay composition.
        previewView = PreviewView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
        root.addView(previewView)

        // 2. High-contrast `#1E1512` top & bottom scrim bars with static scan frame (`DC-SJ-02`, reduced motion).
        val overlayContainer = FrameLayout(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }

        // Static rounded reticle centered on screen (honors reduced motion — zero pulsing animation).
        val frameSizePx = dp(248)
        val reticleView = View(this).apply {
            layoutParams = FrameLayout.LayoutParams(frameSizePx, frameSizePx, Gravity.CENTER)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(20).toFloat()
                setColor(Color.TRANSPARENT)
                setStroke(dp(3), COLOR_SUNGOLD)
            }
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        overlayContainer.addView(reticleView)

        // Top bar: RTL-aware Close button (`Gravity.START`), centered title, Flash toggle (`Gravity.END`).
        val topBar = FrameLayout(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            )
            setBackgroundColor(COLOR_ESPRESSO_SCRIM)
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }

        val closeButton = Button(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                dp(48),
                Gravity.TOP or Gravity.START,
            )
            minWidth = dp(48)
            minHeight = dp(48)
            text = closeLabel
            contentDescription = closeLabel
            isAllCaps = false
            setTextColor(COLOR_WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = Typeface.DEFAULT_BOLD
            background = roundedButtonDrawable(COLOR_BUTTON_FILL, COLOR_WHITE)
            setPadding(dp(16), 0, dp(16), 0)
            setOnClickListener {
                if (resultDelivered.compareAndSet(false, true)) {
                    releaseCamera()
                    setResult(Activity.RESULT_CANCELED)
                    finish()
                }
            }
        }
        topBar.addView(closeButton)

        flashButton = Button(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                dp(48),
                Gravity.TOP or Gravity.END,
            )
            minWidth = dp(48)
            minHeight = dp(48)
            text = flashLabel
            contentDescription = "$flashLabel off"
            isAllCaps = false
            setTextColor(COLOR_WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = Typeface.DEFAULT_BOLD
            background = roundedButtonDrawable(COLOR_BUTTON_FILL, COLOR_WHITE)
            setPadding(dp(16), 0, dp(16), 0)
            visibility = View.GONE
            setOnClickListener {
                val cam = activeCamera ?: return@setOnClickListener
                if (!cam.cameraInfo.hasFlashUnit()) return@setOnClickListener
                torchEnabled = !torchEnabled
                cam.cameraControl.enableTorch(torchEnabled)
                contentDescription = if (torchEnabled) "$flashBaseLabel on" else "$flashBaseLabel off"
                background = roundedButtonDrawable(
                    if (torchEnabled) COLOR_SUNGOLD else COLOR_BUTTON_FILL,
                    if (torchEnabled) COLOR_ESPRESSO_SOLID else COLOR_WHITE,
                )
                setTextColor(if (torchEnabled) COLOR_ESPRESSO_SOLID else COLOR_WHITE)
            }
        }
        topBar.addView(flashButton)

        val titleView = TextView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER_HORIZONTAL,
            ).apply {
                topMargin = dp(56)
            }
            text = titleText
            gravity = Gravity.CENTER
            setTextColor(COLOR_WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            typeface = Typeface.DEFAULT_BOLD
        }
        topBar.addView(titleView)
        overlayContainer.addView(topBar)

        // Bottom bar: guidance text + 1-tap `>= 48dp` `"Enter Manually"` fallback button.
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            )
            setBackgroundColor(COLOR_ESPRESSO_SCRIM)
            setPadding(dp(20), dp(16), dp(20), dp(24))
        }

        val hintView = TextView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(14)
            }
            text = hintText
            gravity = Gravity.CENTER
            setTextColor(COLOR_WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        }
        bottomBar.addView(hintView)

        val manualButton = Button(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(48),
            )
            minHeight = dp(48)
            text = manualLabel
            contentDescription = manualLabel
            isAllCaps = false
            setTextColor(COLOR_ESPRESSO_SOLID)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = Typeface.DEFAULT_BOLD
            background = roundedButtonDrawable(COLOR_SUNGOLD, COLOR_SUNGOLD)
            setOnClickListener {
                if (resultDelivered.compareAndSet(false, true)) {
                    releaseCamera()
                    setResult(Activity.RESULT_CANCELED)
                    finish()
                }
            }
        }
        bottomBar.addView(manualButton)
        overlayContainer.addView(bottomBar)

        // Respect Android system status & navigation bar insets (Android 15 edge-to-edge safe).
        ViewCompat.setOnApplyWindowInsetsListener(overlayContainer) { _, insets ->
            val sysBars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            topBar.setPadding(
                dp(16) + sysBars.left,
                dp(16) + sysBars.top,
                dp(16) + sysBars.right,
                dp(16),
            )
            bottomBar.setPadding(
                dp(20) + sysBars.left,
                dp(16),
                dp(20) + sysBars.right,
                dp(24) + sysBars.bottom,
            )
            insets
        }

        root.addView(overlayContainer)
        return root
    }

    private fun startCamera() {
        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener(
            {
                if (isFinishing ||
                    isDestroyed ||
                    resultDelivered.get() ||
                    !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
                ) {
                    return@addListener
                }
                try {
                    val provider = providerFuture.get()
                    cameraProvider = provider
                    provider.unbindAll()

                    val preview = Preview.Builder().build().also { p ->
                        p.surfaceProvider = previewView.surfaceProvider
                    }

                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                        .also { ia ->
                            ia.setAnalyzer(analysisExecutor) { imageProxy ->
                                analyzeQrFrame(imageProxy)
                            }
                        }

                    val selector = if (provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)) {
                        CameraSelector.DEFAULT_BACK_CAMERA
                    } else if (provider.hasCamera(CameraSelector.DEFAULT_FRONT_CAMERA)) {
                        CameraSelector.DEFAULT_FRONT_CAMERA
                    } else {
                        finishWithError(QrScannerBridge.ERROR_CAMERA_UNAVAILABLE)
                        return@addListener
                    }

                    val cam = provider.bindToLifecycle(this, selector, preview, analysis)
                    activeCamera = cam
                    torchEnabled = false
                    flashButton.contentDescription = "$flashBaseLabel off"
                    flashButton.background = roundedButtonDrawable(COLOR_BUTTON_FILL, COLOR_WHITE)
                    flashButton.setTextColor(COLOR_WHITE)
                    flashButton.visibility =
                        if (cam.cameraInfo.hasFlashUnit()) View.VISIBLE else View.GONE
                } catch (_: Throwable) {
                    finishWithError(QrScannerBridge.ERROR_CAMERA_UNAVAILABLE)
                }
            },
            ContextCompat.getMainExecutor(this),
        )
    }

    private fun releaseCamera() {
        runCatching {
            if (torchEnabled) {
                activeCamera?.cameraControl?.enableTorch(false)
                torchEnabled = false
            }
            cameraProvider?.unbindAll()
        }
        activeCamera = null
    }

    private fun analyzeQrFrame(imageProxy: ImageProxy) {
        var luminance: ByteArray? = null
        var rowBuf: ByteArray? = null
        try {
            if (resultDelivered.get()) return
            val width = imageProxy.width
            val height = imageProxy.height
            if (width <= 0 || height <= 0 || imageProxy.planes.isEmpty()) return

            val yPlane = imageProxy.planes[0]
            val yBuffer = yPlane.buffer
            val rowStride = yPlane.rowStride
            val pixelStride = yPlane.pixelStride
            val lum = ByteArray(width * height)
            luminance = lum

            if (pixelStride == 1 && rowStride == width) {
                yBuffer.rewind()
                val available = minOf(yBuffer.remaining(), lum.size)
                yBuffer.get(lum, 0, available)
            } else {
                val rb = ByteArray(rowStride)
                rowBuf = rb
                for (row in 0 until height) {
                    val rowStart = row * rowStride
                    if (rowStart >= yBuffer.limit()) break
                    yBuffer.position(rowStart)
                    val toRead = minOf(rowStride, yBuffer.remaining())
                    yBuffer.get(rb, 0, toRead)
                    val dstOffset = row * width
                    if (pixelStride == 1) {
                        val copyLen = minOf(width, toRead)
                        System.arraycopy(rb, 0, lum, dstOffset, copyLen)
                    } else {
                        for (col in 0 until width) {
                            val srcIdx = col * pixelStride
                            if (srcIdx < toRead) {
                                lum[dstOffset + col] = rb[srcIdx]
                            }
                        }
                    }
                }
            }

            val source = PlanarYUVLuminanceSource(
                lum,
                width,
                height,
                0,
                0,
                width,
                height,
                false,
            )
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            val decoded = try {
                qrReader.decodeWithState(bitmap)
            } catch (_: NotFoundException) {
                null
            } finally {
                qrReader.reset()
            }

            val rawText = decoded?.text
            if (!rawText.isNullOrEmpty() && resultDelivered.compareAndSet(false, true)) {
                deliverValidatedResult(rawText)
            }
        } catch (_: Throwable) {
            // Never log frame contents or throw from analyzer thread.
        } finally {
            luminance?.fill(0)
            rowBuf?.fill(0)
            imageProxy.close()
        }
    }

    private fun deliverValidatedResult(rawText: String) {
        val outcome = QrScannerBridge.validatePayloadForMode(rawText, scanMode)
        runOnUiThread {
            releaseCamera()
            when (outcome) {
                is QrScannerBridge.ValidationOutcome.AcceptedString -> {
                    val data = Intent().apply {
                        putExtra(QrScannerBridge.EXTRA_RESULT_PAYLOAD, outcome.sanitized)
                    }
                    setResult(Activity.RESULT_OK, data)
                }
                is QrScannerBridge.ValidationOutcome.AcceptedRecoveryKey -> {
                    // Hand off strictly in-process as zeroizable ByteArray (zero Binder IPC Intent extras!).
                    QrScannerBridge.storeRecoveryKeyBytes(outcome.keyBytes)
                    val data = Intent().apply {
                        putExtra(QrScannerBridge.EXTRA_RESULT_IS_RECOVERY_KEY, true)
                    }
                    setResult(Activity.RESULT_OK, data)
                }
                is QrScannerBridge.ValidationOutcome.Rejected -> {
                    val data = Intent().apply {
                        putExtra(QrScannerBridge.EXTRA_RESULT_ERROR_CODE, outcome.errorCode)
                    }
                    setResult(Activity.RESULT_OK, data)
                }
            }
            finish()
        }
    }

    private fun finishWithError(errorCode: String) {
        if (!resultDelivered.compareAndSet(false, true)) return
        runOnUiThread {
            releaseCamera()
            val data = Intent().apply {
                putExtra(QrScannerBridge.EXTRA_RESULT_ERROR_CODE, errorCode)
            }
            setResult(Activity.RESULT_OK, data)
            finish()
        }
    }

    private fun defaultTitleForMode(mode: String): String = when (mode) {
        QrScannerBridge.MODE_PAYMENT -> "Scan Payment QR"
        QrScannerBridge.MODE_JOIN -> "Scan Community Invite"
        QrScannerBridge.MODE_ADMIN -> "Scan Admin Login QR"
        QrScannerBridge.MODE_CONTACT -> "Scan Neighbor Profile"
        QrScannerBridge.MODE_RECOVERY_KEY -> "Scan Recovery Key"
        else -> "Scan QR"
    }

    private fun sanitizeUiLabel(raw: String?, fallback: String): String {
        if (raw.isNullOrBlank()) return fallback
        val clean = raw.trim().filter { ch ->
            val code = ch.code
            code >= 0x20 && code != 0x7F && code !in 0x202A..0x202E && code !in 0x2066..0x2069
        }
        if (clean.isEmpty()) return fallback
        return if (clean.length > 120) clean.substring(0, 120) else clean
    }

    private fun roundedButtonDrawable(fillColor: Int, strokeColor: Int): GradientDrawable {
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(24).toFloat()
            setColor(fillColor)
            setStroke(dp(1), strokeColor)
        }
    }

    private fun dp(value: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics,
        ).toInt()
    }
}
