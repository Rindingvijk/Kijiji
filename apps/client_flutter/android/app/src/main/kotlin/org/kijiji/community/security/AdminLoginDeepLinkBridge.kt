package org.kijiji.community.security

import android.content.Intent
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.Locale

/**
 * Zero-Permission Android Deep-Link Bridge for Same-Relay Admin Dashboard QR Login
 * (`org.kijiji.community/admin_login_deeplink`, `ADR-0006` §12).
 *
 * Security invariants (fail-closed):
 * - Zero Android camera or location permissions required: Samsung/Android native system camera
 *   dispatches `ACTION_VIEW` for `kijiji-admin-login://v1?...` directly into `MainActivity`.
 * - Strictly validates prefix `kijiji-admin-login://v1?` (case-insensitive), `<= 512` chars,
 *   zero control/BiDi/whitespace/quote/angle-bracket/backslash/fragment characters, and rejects
 *   any URI containing `poll_secret`.
 * - Buffers cold-start intent URI for Dart `consumePendingUri` (single-consume) and pushes live
 *   `onNewIntent` URIs immediately over `onAdminLoginUri` on the main thread.
 */
class AdminLoginDeepLinkBridge : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/admin_login_deeplink"
        const val METHOD_CONSUME_PENDING_URI: String = "consumePendingUri"
        const val EVENT_ON_ADMIN_LOGIN_URI: String = "onAdminLoginUri"
        const val MAX_URI_LENGTH: Int = 512
        private const val REQUIRED_PREFIX: String = "kijiji-admin-login://v1?"

        internal fun sanitizeAdminLoginUri(raw: String?): String? {
            if (raw == null) return null
            val trimmed = raw.trim()
            if (trimmed.length <= REQUIRED_PREFIX.length || trimmed.length > MAX_URI_LENGTH) {
                return null
            }
            if (!trimmed.regionMatches(
                    0,
                    REQUIRED_PREFIX,
                    0,
                    REQUIRED_PREFIX.length,
                    ignoreCase = true,
                )
            ) {
                return null
            }
            if (trimmed.lowercase(Locale.US).contains("poll_secret")) {
                return null
            }
            for (ch in trimmed) {
                val code = ch.code
                if (ch.isWhitespace() ||
                    code <= 0x1F ||
                    (code in 0x7F..0x9F) ||
                    (code in 0x200B..0x200F) ||
                    (code in 0x202A..0x202E) ||
                    (code in 0x2066..0x2069) ||
                    code == 0x061C ||
                    code == 0xFEFF ||
                    ch == '<' ||
                    ch == '>' ||
                    ch == '\\' ||
                    ch == '"' ||
                    ch == '\'' ||
                    ch == '#'
                ) {
                    return null
                }
            }
            return trimmed
        }
    }

    private val mainHandler: Handler = Handler(Looper.getMainLooper())
    private var channel: MethodChannel? = null
    private var pendingUri: String? = null

    fun register(messenger: BinaryMessenger) {
        val methodChannel = MethodChannel(messenger, CHANNEL_NAME)
        methodChannel.setMethodCallHandler(this)
        channel = methodChannel
    }

    fun captureInitialIntent(intent: Intent?) {
        val sanitized = extractValidatedUri(intent) ?: return
        pendingUri = sanitized
    }

    fun onNewIntent(intent: Intent?) {
        val sanitized = extractValidatedUri(intent) ?: return
        val activeChannel = channel
        if (activeChannel == null) {
            pendingUri = sanitized
            return
        }
        pendingUri = null
        mainHandler.post {
            try {
                channel?.invokeMethod(EVENT_ON_ADMIN_LOGIN_URI, sanitized)
            } catch (_: Throwable) {
                pendingUri = sanitized
            }
        }
    }

    fun dispose() {
        channel?.setMethodCallHandler(null)
        channel = null
        pendingUri = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_CONSUME_PENDING_URI -> {
                val uri = pendingUri
                pendingUri = null
                result.success(uri)
            }
            else -> result.notImplemented()
        }
    }

    private fun extractValidatedUri(intent: Intent?): String? {
        if (intent == null) return null
        val action = intent.action
        if (action != null && action != Intent.ACTION_VIEW) {
            return null
        }
        return sanitizeAdminLoginUri(intent.dataString)
    }
}
