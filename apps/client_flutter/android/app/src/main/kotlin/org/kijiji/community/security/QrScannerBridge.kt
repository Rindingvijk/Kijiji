package org.kijiji.community.security

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.lang.ref.WeakReference
import java.util.Locale

/**
 * Tier-1 Pure-FOSS CameraX + ZXing QR Scanner Bridge (`org.kijiji.community/qr_scanner`,
 * `ADR-0002` Sprint J Addendum, `SEC-SJ-02`, `DC-SJ-02`).
 *
 * Security invariants (fail-closed):
 * - Runtime-requests `android.permission.CAMERA` strictly on explicit user tap (`scanQr`),
 *   returning typed `CAMERA_PERMISSION_DENIED` or `CAMERA_UNAVAILABLE` if denied or absent.
 * - Enforces strict `<= 2048`-char ceiling, zero control/BiDi/HTML/whitespace/backslash chars,
 *   and mode-partitioned allowlists (`payment`, `join`, `admin`, `contact`, `recovery_key`).
 * - Rejects `nsec1`/`ncryptsec1` in any non-`recovery_key` mode with `QR_KEY_IN_WRONG_MODE`
 *   and any other disallowed payload with `QR_PAYLOAD_REJECTED` (zero raw payload echo!).
 * - Transfers `recovery_key` payloads strictly in-process as zeroizable `ByteArray` (`0` Intent
 *   Binder extras, `0` `Log.*`, `0` disk writes), zeroing unconditionally in `finally { fill(0) }`.
 */
class QrScannerBridge(activity: Activity) : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/qr_scanner"
        const val METHOD_SCAN_QR: String = "scanQr"

        const val REQUEST_CODE_SCAN_QR: Int = 0x4B51
        const val REQUEST_CODE_CAMERA_PERMISSION: Int = 0x4B52

        const val MODE_PAYMENT: String = "payment"
        const val MODE_JOIN: String = "join"
        const val MODE_ADMIN: String = "admin"
        const val MODE_CONTACT: String = "contact"
        const val MODE_RECOVERY_KEY: String = "recovery_key"

        const val MAX_QR_LENGTH: Int = 2048

        const val ERROR_CAMERA_UNAVAILABLE: String = "CAMERA_UNAVAILABLE"
        const val ERROR_CAMERA_PERMISSION_DENIED: String = "CAMERA_PERMISSION_DENIED"
        const val ERROR_QR_PAYLOAD_REJECTED: String = "QR_PAYLOAD_REJECTED"
        const val ERROR_QR_KEY_IN_WRONG_MODE: String = "QR_KEY_IN_WRONG_MODE"
        const val ERROR_SCANNER_BUSY: String = "SCANNER_BUSY"
        const val ERROR_INVALID_ARGUMENT: String = "INVALID_ARGUMENT"

        internal const val EXTRA_SCAN_MODE: String = "org.kijiji.community.extra.QR_MODE"
        internal const val EXTRA_TITLE: String = "org.kijiji.community.extra.QR_TITLE"
        internal const val EXTRA_HINT: String = "org.kijiji.community.extra.QR_HINT"
        internal const val EXTRA_MANUAL_LABEL: String = "org.kijiji.community.extra.QR_MANUAL_LABEL"
        internal const val EXTRA_CLOSE_LABEL: String = "org.kijiji.community.extra.QR_CLOSE_LABEL"
        internal const val EXTRA_FLASH_LABEL: String = "org.kijiji.community.extra.QR_FLASH_LABEL"

        internal const val EXTRA_RESULT_PAYLOAD: String = "org.kijiji.community.extra.QR_RESULT_PAYLOAD"
        internal const val EXTRA_RESULT_IS_RECOVERY_KEY: String =
            "org.kijiji.community.extra.QR_RESULT_IS_RECOVERY_KEY"
        internal const val EXTRA_RESULT_ERROR_CODE: String =
            "org.kijiji.community.extra.QR_RESULT_ERROR_CODE"

        private val VALID_MODES: Set<String> = setOf(
            MODE_PAYMENT,
            MODE_JOIN,
            MODE_ADMIN,
            MODE_CONTACT,
            MODE_RECOVERY_KEY,
        )

        // Single-use in-process zeroizable handoff strictly for `recovery_key` scans so raw
        // `nsec1`/`ncryptsec1` material NEVER crosses Binder IPC via Intent extras (`SEC-SJ-02`).
        private val recoveryKeyLock = Any()
        private var pendingRecoveryKeyBytes: ByteArray? = null

        internal fun storeRecoveryKeyBytes(bytes: ByteArray) {
            synchronized(recoveryKeyLock) {
                pendingRecoveryKeyBytes?.fill(0)
                pendingRecoveryKeyBytes = bytes
            }
        }

        internal fun consumeRecoveryKeyBytes(): ByteArray? {
            return synchronized(recoveryKeyLock) {
                val out = pendingRecoveryKeyBytes
                pendingRecoveryKeyBytes = null
                out
            }
        }

        internal fun clearRecoveryKeyBytes() {
            synchronized(recoveryKeyLock) {
                pendingRecoveryKeyBytes?.fill(0)
                pendingRecoveryKeyBytes = null
            }
        }

        internal sealed class ValidationOutcome {
            data class AcceptedString(val sanitized: String) : ValidationOutcome()
            data class AcceptedRecoveryKey(val keyBytes: ByteArray) : ValidationOutcome() {
                override fun toString(): String = "AcceptedRecoveryKey(<REDACTED>)"
            }
            data class Rejected(val errorCode: String) : ValidationOutcome()
        }

        internal fun isValidMode(mode: String?): Boolean = mode != null && VALID_MODES.contains(mode)

        private fun isBech32BodyChar(ch: Char): Boolean {
            val c = ch.lowercaseChar()
            return (c in '0'..'9' && c != '1') ||
                (c in 'a'..'z' && c != 'b' && c != 'i' && c != 'o')
        }

        private fun isBech32WithPrefix(lower: String, prefix: String, minBodyLen: Int, exactBodyLen: Int? = null): Boolean {
            if (!lower.startsWith(prefix)) return false
            val body = lower.substring(prefix.length)
            if (exactBodyLen != null) {
                if (body.length != exactBodyLen) return false
            } else if (body.length < minBodyLen) {
                return false
            }
            for (ch in body) {
                if (!isBech32BodyChar(ch)) return false
            }
            return true
        }

        private fun isBolt11Payload(lower: String): Boolean {
            val rest = when {
                lower.startsWith("lnbcrt") -> lower.substring("lnbcrt".length)
                lower.startsWith("lnbc") -> lower.substring("lnbc".length)
                else -> return false
            }
            if (rest.length < 16) return false
            val sep = rest.lastIndexOf('1')
            if (sep < 0 || sep + 7 > rest.length) return false
            for (i in 0 until sep) {
                val ch = rest[i]
                if (!(ch in '0'..'9' || ch in 'a'..'z')) return false
            }
            for (i in (sep + 1) until rest.length) {
                if (!isBech32BodyChar(rest[i])) return false
            }
            return true
        }

        private fun isSparkSchemeUri(trimmed: String, lower: String): Boolean {
            val prefixLen = when {
                lower.startsWith("spark:") -> "spark:".length
                lower.startsWith("sparkrt:") -> "sparkrt:".length
                else -> return false
            }
            if (trimmed.length <= prefixLen) return false
            if (!AppDeepLinkBridge.isPrintableAsciiOnly(trimmed) ||
                AppDeepLinkBridge.hasForbiddenControlOrBidiOrHtml(trimmed)
            ) {
                return false
            }
            if (lower.contains("nsec1") || lower.contains("ncryptsec1") || lower.contains("poll_secret")) {
                return false
            }
            return true
        }

        /**
         * Canonical `handle@public.fqdn` matching `core_protocol_engine::handles_and_profiles`.
         */
        internal fun isCanonicalHandleAtPublicFqdn(raw: String): Boolean {
            val atIdx = raw.indexOf('@')
            if (atIdx <= 0 || raw.indexOf('@', atIdx + 1) != -1) return false
            val handle = raw.substring(0, atIdx).lowercase(Locale.US)
            val domain = raw.substring(atIdx + 1).lowercase(Locale.US)
            if (handle.length !in 3..32) return false
            val first = handle.first()
            val last = handle.last()
            if (!(first in 'a'..'z' || first in '0'..'9')) return false
            if (!(last in 'a'..'z' || last in '0'..'9')) return false
            var prevPunct = false
            var allDigits = true
            for (ch in handle) {
                val isAlpha = ch in 'a'..'z'
                val isDigit = ch in '0'..'9'
                val isPunct = ch == '.' || ch == '_' || ch == '-'
                if (!isAlpha && !isDigit && !isPunct) return false
                if (!isDigit) allDigits = false
                if (isPunct && prevPunct) return false
                prevPunct = isPunct
            }
            if (allDigits) return false
            return AppDeepLinkBridge.isValidPublicFqdn(domain)
        }

        internal fun isBareBitcoinBech32Address(trimmed: String, lower: String): Boolean {
            if (trimmed.length !in 14..90) return false
            // BIP-173 / BIP-350 forbids mixed-case Bech32 addresses.
            if (trimmed != lower && trimmed != trimmed.uppercase(Locale.US)) return false
            return when {
                lower.startsWith("bcrt1") ->
                    isBech32WithPrefix(lower, "bcrt1", minBodyLen = 9)
                lower.startsWith("bc1") ->
                    isBech32WithPrefix(lower, "bc1", minBodyLen = 11)
                else -> false
            }
        }

        internal fun looksLikePrivateNostrKeyOrSeed(trimmed: String): Boolean {
            val lower = trimmed.lowercase(Locale.US)
            if (lower.isEmpty()) return false
            val stripped = if (lower.startsWith("nostr:")) {
                lower.substring("nostr:".length)
            } else {
                lower
            }
            if (stripped.startsWith("nsec1") || stripped.startsWith("ncryptsec1")) {
                return true
            }
            // QA-SJ-04: Detect 12- or 24-word lowercase ASCII alphabetic seed phrases BEFORE
            // whitespace rejection so non-recovery modes return `QR_KEY_IN_WRONG_MODE` cleanly
            // without echoing secret words (100% parity with Dart `qr_scanner_bridge.dart:194-224`).
            val words = lower.split(Regex("\\s+")).filter { it.isNotEmpty() }
            if (words.size == 12 || words.size == 24) {
                var allAlpha = true
                for (w in words) {
                    if (w.length !in 2..12) {
                        allAlpha = false
                        break
                    }
                    for (ch in w) {
                        if (ch !in 'a'..'z') {
                            allAlpha = false
                            break
                        }
                    }
                    if (!allAlpha) break
                }
                if (allAlpha) return true
            }
            return false
        }

        /**
         * Fail-closed mode-partitioned QR payload validator (`SEC-SJ-02`, `QA-SJ-04`).
         */
        internal fun validatePayloadForMode(raw: String?, mode: String): ValidationOutcome {
            if (!isValidMode(mode) || raw == null) {
                return ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
            }
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > MAX_QR_LENGTH) {
                return ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
            }

            if (mode != MODE_RECOVERY_KEY && looksLikePrivateNostrKeyOrSeed(trimmed)) {
                return ValidationOutcome.Rejected(ERROR_QR_KEY_IN_WRONG_MODE)
            }

            if (!AppDeepLinkBridge.isPrintableAsciiOnly(trimmed) ||
                AppDeepLinkBridge.hasForbiddenControlOrBidiOrHtml(trimmed)
            ) {
                return ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
            }

            val lower = trimmed.lowercase(Locale.US)

            return when (mode) {
                MODE_PAYMENT -> {
                    val accepted = when {
                        lower.startsWith("lightning:") || lower.startsWith("bitcoin:") ->
                            AppDeepLinkBridge.sanitizePaymentDeepLinkUri(trimmed)
                        lower.startsWith("spark:") || lower.startsWith("sparkrt:") ->
                            if (isSparkSchemeUri(trimmed, lower)) trimmed else null
                        isBech32WithPrefix(lower, "spark1", minBodyLen = 10) ||
                            isBech32WithPrefix(lower, "sparkrt1", minBodyLen = 10) ->
                            lower
                        isBareBitcoinBech32Address(trimmed, lower) -> lower
                        isBolt11Payload(lower) -> lower
                        isBech32WithPrefix(lower, "lnurl1", minBodyLen = 10) -> lower
                        isCanonicalHandleAtPublicFqdn(lower) -> lower
                        else -> null
                    }
                    if (accepted != null) {
                        ValidationOutcome.AcceptedString(accepted)
                    } else {
                        ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
                    }
                }
                MODE_JOIN -> {
                    val sanitized = AppDeepLinkBridge.sanitizeNostrCommunityUri(trimmed)
                    if (sanitized != null) {
                        ValidationOutcome.AcceptedString(sanitized)
                    } else {
                        ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
                    }
                }
                MODE_ADMIN -> {
                    val sanitized = if (lower.contains("nsec1") || lower.contains("ncryptsec1")) {
                        null
                    } else {
                        AdminLoginDeepLinkBridge.sanitizeAdminLoginUri(trimmed)
                    }
                    if (sanitized != null) {
                        ValidationOutcome.AcceptedString(sanitized)
                    } else {
                        ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
                    }
                }
                MODE_CONTACT -> {
                    val accepted = when {
                        isBech32WithPrefix(lower, "npub1", minBodyLen = 58, exactBodyLen = 58) -> lower
                        lower.startsWith("nostr:") &&
                            isBech32WithPrefix(
                                lower.substring("nostr:".length),
                                "npub1",
                                minBodyLen = 58,
                                exactBodyLen = 58,
                            ) -> lower
                        isCanonicalHandleAtPublicFqdn(lower) -> lower
                        else -> null
                    }
                    if (accepted != null) {
                        ValidationOutcome.AcceptedString(accepted)
                    } else {
                        ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
                    }
                }
                MODE_RECOVERY_KEY -> {
                    val validKey =
                        isBech32WithPrefix(lower, "ncryptsec1", minBodyLen = 20) ||
                            isBech32WithPrefix(lower, "nsec1", minBodyLen = 58, exactBodyLen = 58)
                    if (validKey) {
                        ValidationOutcome.AcceptedRecoveryKey(lower.toByteArray(Charsets.UTF_8))
                    } else {
                        ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
                    }
                }
                else -> ValidationOutcome.Rejected(ERROR_QR_PAYLOAD_REJECTED)
            }
        }
    }

    private data class PendingScanRequest(
        val result: MethodChannel.Result,
        val mode: String,
        val title: String?,
        val hint: String?,
        val manualLabel: String?,
        val closeLabel: String?,
        val flashLabel: String?,
    )

    private val activityRef: WeakReference<Activity> = WeakReference(activity)
    private val mainHandler: Handler = Handler(Looper.getMainLooper())
    private val lock = Any()
    private var pendingScan: PendingScanRequest? = null
    private var channel: MethodChannel? = null

    fun register(messenger: BinaryMessenger) {
        val methodChannel = MethodChannel(messenger, CHANNEL_NAME)
        methodChannel.setMethodCallHandler(this)
        channel = methodChannel
    }

    fun dispose() {
        channel?.setMethodCallHandler(null)
        channel = null
        clearRecoveryKeyBytes()
        val dangling = synchronized(lock) {
            val current = pendingScan
            pendingScan = null
            current
        }
        if (dangling != null) {
            mainHandler.post { dangling.result.success(null) }
        }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_SCAN_QR -> handleScanQr(call, result)
            else -> result.notImplemented()
        }
    }

    private fun handleScanQr(call: MethodCall, result: MethodChannel.Result) {
        val argsMap = call.arguments as? Map<*, *>
        val mode = when (val a = call.arguments) {
            is String -> a.trim()
            is Map<*, *> -> (a["mode"] as? String)?.trim()
            else -> null
        }
        if (!isValidMode(mode) || mode == null) {
            result.error(ERROR_INVALID_ARGUMENT, "Unsupported QR scanner mode.", null)
            return
        }

        val activity = activityRef.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            result.error(ERROR_CAMERA_UNAVAILABLE, "Activity unavailable for QR scanning.", null)
            return
        }

        val hasCamera = runCatching {
            activity.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
        }.getOrDefault(false)
        if (!hasCamera) {
            result.error(ERROR_CAMERA_UNAVAILABLE, "No camera hardware available on this device.", null)
            return
        }

        val request = PendingScanRequest(
            result = result,
            mode = mode,
            title = argsMap?.get("title") as? String,
            hint = argsMap?.get("hint") as? String,
            manualLabel = argsMap?.get("manualLabel") as? String,
            closeLabel = argsMap?.get("closeLabel") as? String,
            flashLabel = argsMap?.get("flashLabel") as? String,
        )

        synchronized(lock) {
            if (pendingScan != null) {
                result.error(ERROR_SCANNER_BUSY, "A QR scanner session is already active.", null)
                return
            }
            pendingScan = request
        }

        val granted = ContextCompat.checkSelfPermission(activity, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) {
            launchScannerActivity(activity, request)
        } else {
            ActivityCompat.requestPermissions(
                activity,
                arrayOf(Manifest.permission.CAMERA),
                REQUEST_CODE_CAMERA_PERMISSION,
            )
        }
    }

    fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ): Boolean {
        if (requestCode != REQUEST_CODE_CAMERA_PERMISSION) {
            return false
        }
        val current = synchronized(lock) { pendingScan } ?: return true
        val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            finishError(ERROR_CAMERA_PERMISSION_DENIED, "Camera permission was denied.")
            return true
        }
        val activity = activityRef.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            finishError(ERROR_CAMERA_UNAVAILABLE, "Activity unavailable for QR scanning.")
            return true
        }
        launchScannerActivity(activity, current)
        return true
    }

    @Suppress("DEPRECATION")
    private fun launchScannerActivity(activity: Activity, request: PendingScanRequest) {
        try {
            val intent = Intent(activity, QrScannerActivity::class.java).apply {
                putExtra(EXTRA_SCAN_MODE, request.mode)
                request.title?.let { putExtra(EXTRA_TITLE, it) }
                request.hint?.let { putExtra(EXTRA_HINT, it) }
                request.manualLabel?.let { putExtra(EXTRA_MANUAL_LABEL, it) }
                request.closeLabel?.let { putExtra(EXTRA_CLOSE_LABEL, it) }
                request.flashLabel?.let { putExtra(EXTRA_FLASH_LABEL, it) }
            }
            activity.startActivityForResult(intent, REQUEST_CODE_SCAN_QR)
        } catch (_: Throwable) {
            finishError(ERROR_CAMERA_UNAVAILABLE, "Unable to launch QR scanner.")
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != REQUEST_CODE_SCAN_QR) {
            return false
        }
        val request = synchronized(lock) {
            val current = pendingScan
            pendingScan = null
            current
        } ?: run {
            clearRecoveryKeyBytes()
            return true
        }

        if (resultCode != Activity.RESULT_OK || data == null) {
            clearRecoveryKeyBytes()
            mainHandler.post { request.result.success(null) }
            return true
        }

        val errCode = data.getStringExtra(EXTRA_RESULT_ERROR_CODE)
        if (!errCode.isNullOrEmpty()) {
            clearRecoveryKeyBytes()
            val message = when (errCode) {
                ERROR_CAMERA_PERMISSION_DENIED -> "Camera permission was denied."
                ERROR_CAMERA_UNAVAILABLE -> "Camera is currently unavailable."
                ERROR_QR_KEY_IN_WRONG_MODE -> "Private recovery key cannot be scanned in this mode."
                else -> "Scanned QR code is not valid for this action."
            }
            mainHandler.post { request.result.error(errCode, message, null) }
            return true
        }

        val isRecoveryKey = data.getBooleanExtra(EXTRA_RESULT_IS_RECOVERY_KEY, false)
        if (request.mode == MODE_RECOVERY_KEY || isRecoveryKey) {
            val keyBytes = consumeRecoveryKeyBytes()
            if (request.mode != MODE_RECOVERY_KEY || keyBytes == null || keyBytes.isEmpty()) {
                keyBytes?.fill(0)
                mainHandler.post {
                    request.result.error(
                        ERROR_QR_PAYLOAD_REJECTED,
                        "Scanned QR code is not a valid recovery key.",
                        null,
                    )
                }
                return true
            }
            val posted = mainHandler.post {
                var successInvoked = false
                try {
                    // MethodChannel serializes ByteArray synchronously inside result.success().
                    successInvoked = true
                    request.result.success(keyBytes)
                } catch (_: Throwable) {
                    if (!successInvoked) {
                        request.result.error(
                            ERROR_QR_PAYLOAD_REJECTED,
                            "Failed delivering recovery key.",
                            null,
                        )
                    }
                } finally {
                    keyBytes.fill(0)
                }
            }
            if (!posted) {
                keyBytes.fill(0)
            }
            return true
        }

        clearRecoveryKeyBytes()
        val rawPayload = data.getStringExtra(EXTRA_RESULT_PAYLOAD)
        when (val outcome = validatePayloadForMode(rawPayload, request.mode)) {
            is ValidationOutcome.AcceptedString -> {
                mainHandler.post { request.result.success(outcome.sanitized) }
            }
            is ValidationOutcome.AcceptedRecoveryKey -> {
                outcome.keyBytes.fill(0)
                mainHandler.post {
                    request.result.error(
                        ERROR_QR_KEY_IN_WRONG_MODE,
                        "Private recovery key cannot be scanned in this mode.",
                        null,
                    )
                }
            }
            is ValidationOutcome.Rejected -> {
                val msg = if (outcome.errorCode == ERROR_QR_KEY_IN_WRONG_MODE) {
                    "Private recovery key cannot be scanned in this mode."
                } else {
                    "Scanned QR code is not valid for this action."
                }
                mainHandler.post { request.result.error(outcome.errorCode, msg, null) }
            }
        }
        return true
    }

    private fun finishError(code: String, message: String) {
        clearRecoveryKeyBytes()
        val request = synchronized(lock) {
            val current = pendingScan
            pendingScan = null
            current
        } ?: return
        mainHandler.post { request.result.error(code, message, null) }
    }
}
