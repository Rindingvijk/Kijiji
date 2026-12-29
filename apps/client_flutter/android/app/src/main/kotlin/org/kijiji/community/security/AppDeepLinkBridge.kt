package org.kijiji.community.security

import android.content.Intent
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.Locale

/**
 * Tier-1 Hardened Android App Deep-Link Bridge (`org.kijiji.community/app_deeplink`,
 * `ADR-0002` Sprint J Addendum, `ADR-0006` §19.1 #4, `SEC-SJ-03`).
 *
 * Security invariants (fail-closed):
 * - Strictly handles ONLY `nostr+community://`, `lightning:`, and `bitcoin:` `ACTION_VIEW` URIs.
 *   NEVER handles `kijiji-admin-login://` (which remains strictly isolated on `AdminLoginDeepLinkBridge`).
 * - `nostr+community://<valid-public-fqdn>?invite=inv_<32-hex>`: rejects IP literals, `localhost`,
 *   `.local`, `.internal`, `.arpa`, `.lan`, `.home`, `.onion`, `.corp`, `.intranet`, `xn--`, `@`,
 *   ports `:`, extra query params `&`, fragments `#`, and `nsec1`/`ncryptsec1`/`poll_secret`.
 * - `lightning:` / `bitcoin:`: strictly `<= 2048` printable ASCII (`0x21..=0x7E`), zero control,
 *   BiDi, HTML (`<`/`>`), quotes, backslash, or fragment (`#`), zero `nsec1`/`ncryptsec1`, and
 *   ZERO Kotlin network I/O.
 * - Exposes `consumePendingUri()`, `clearPendingUri()`, and live push `onAppDeepLinkUri`.
 */
class AppDeepLinkBridge : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/app_deeplink"
        const val METHOD_CONSUME_PENDING_URI: String = "consumePendingUri"
        const val METHOD_CLEAR_PENDING_URI: String = "clearPendingUri"
        const val EVENT_ON_APP_DEEP_LINK_URI: String = "onAppDeepLinkUri"

        const val MAX_PAYMENT_URI_LENGTH: Int = 2048
        const val MAX_INVITE_URI_LENGTH: Int = 512

        private const val SCHEME_NOSTR_COMMUNITY: String = "nostr+community://"
        private const val SCHEME_LIGHTNING: String = "lightning:"
        private const val SCHEME_BITCOIN: String = "bitcoin:"
        private const val SCHEME_ADMIN_LOGIN: String = "kijiji-admin-login:"

        /**
         * Canonical public lowercase FQDN check mirroring `core_protocol_engine::ssrf::is_valid_public_fqdn`.
         */
        internal fun isValidPublicFqdn(rawDomain: String): Boolean {
            if (rawDomain.isEmpty() || rawDomain.length > 253) return false
            for (ch in rawDomain) {
                if (ch.code > 0x7F) return false
            }
            val domain = rawDomain.lowercase(Locale.US)
            if (!domain.contains('.') ||
                domain.startsWith('.') ||
                domain.endsWith('.') ||
                domain == "localhost" ||
                domain.endsWith(".localhost") ||
                domain.endsWith(".local") ||
                domain.endsWith(".internal") ||
                domain.endsWith(".arpa") ||
                domain.endsWith(".lan") ||
                domain.endsWith(".home") ||
                domain.endsWith(".onion") ||
                domain.endsWith(".corp") ||
                domain.endsWith(".intranet") ||
                domain.endsWith(".localdomain") ||
                domain.endsWith(".i2p")
            ) {
                return false
            }

            val labels = domain.split('.')
            var lastLabel = ""
            for (label in labels) {
                if (label.isEmpty() ||
                    label.length > 63 ||
                    label.startsWith('-') ||
                    label.endsWith('-') ||
                    label.startsWith("xn--")
                ) {
                    return false
                }
                for (ch in label) {
                    val ok = (ch in 'a'..'z') || (ch in '0'..'9') || ch == '-'
                    if (!ok) return false
                }
                lastLabel = label
            }
            // TLD must be >= 2 ASCII letters (automatically rejects all IPv4 literals).
            if (lastLabel.length < 2) return false
            for (ch in lastLabel) {
                if (ch !in 'a'..'z') return false
            }
            return true
        }

        internal fun hasForbiddenControlOrBidiOrHtml(input: String): Boolean {
            for (ch in input) {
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
                    return true
                }
            }
            return false
        }

        internal fun isPrintableAsciiOnly(input: String): Boolean {
            for (ch in input) {
                val code = ch.code
                if (code !in 0x21..0x7E) return false
            }
            return true
        }

        /**
         * Strictly validates `nostr+community://<valid-public-fqdn>?invite=inv_<32-hex>`.
         */
        internal fun sanitizeNostrCommunityUri(raw: String?): String? {
            if (raw == null) return null
            val trimmed = raw.trim()
            if (trimmed.length <= SCHEME_NOSTR_COMMUNITY.length || trimmed.length > MAX_INVITE_URI_LENGTH) {
                return null
            }
            if (!trimmed.regionMatches(
                    0,
                    SCHEME_NOSTR_COMMUNITY,
                    0,
                    SCHEME_NOSTR_COMMUNITY.length,
                    ignoreCase = true,
                )
            ) {
                return null
            }
            if (!isPrintableAsciiOnly(trimmed) || hasForbiddenControlOrBidiOrHtml(trimmed)) {
                return null
            }
            val lower = trimmed.lowercase(Locale.US)
            if (lower.contains("nsec1") || lower.contains("ncryptsec1") || lower.contains("poll_secret")) {
                return null
            }

            val rest = trimmed.substring(SCHEME_NOSTR_COMMUNITY.length)
            val qIdx = rest.indexOf('?')
            if (qIdx <= 0 || rest.indexOf('?', qIdx + 1) != -1) {
                return null
            }
            val host = rest.substring(0, qIdx)
            val query = rest.substring(qIdx + 1)

            // Reject userinfo (`@`), ports (`:`), paths (`/`), or invalid public FQDNs.
            if (host.contains('@') || host.contains(':') || host.contains('/')) {
                return null
            }
            if (!isValidPublicFqdn(host)) {
                return null
            }

            // Strictly single query param: `invite=inv_<32-hex>` (no `&`, no extra params).
            if (query.contains('&') || !query.startsWith("invite=inv_")) {
                return null
            }
            val hexPart = query.substring("invite=inv_".length)
            if (hexPart.length != 32) {
                return null
            }
            for (ch in hexPart) {
                val isHex = (ch in '0'..'9') || (ch in 'a'..'f') || (ch in 'A'..'F')
                if (!isHex) return null
            }

            return "nostr+community://${host.lowercase(Locale.US)}?invite=inv_${hexPart.lowercase(Locale.US)}"
        }

        /**
         * Strictly validates `lightning:` or `bitcoin:` payment deep-link URIs (`SEC-SJ-03`).
         */
        internal fun sanitizePaymentDeepLinkUri(raw: String?): String? {
            if (raw == null) return null
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > MAX_PAYMENT_URI_LENGTH) {
                return null
            }
            val prefixLen = when {
                trimmed.regionMatches(0, SCHEME_LIGHTNING, 0, SCHEME_LIGHTNING.length, ignoreCase = true) ->
                    SCHEME_LIGHTNING.length
                trimmed.regionMatches(0, SCHEME_BITCOIN, 0, SCHEME_BITCOIN.length, ignoreCase = true) ->
                    SCHEME_BITCOIN.length
                else -> return null
            }
            if (trimmed.length <= prefixLen) {
                return null
            }
            if (!isPrintableAsciiOnly(trimmed) || hasForbiddenControlOrBidiOrHtml(trimmed)) {
                return null
            }
            val lower = trimmed.lowercase(Locale.US)
            if (lower.contains("nsec1") || lower.contains("ncryptsec1") || lower.contains("poll_secret")) {
                return null
            }
            return trimmed
        }

        /**
         * Master fail-closed sanitizer for `AppDeepLinkBridge` (`SEC-SJ-03`):
         * rejects `kijiji-admin-login://` and any scheme outside `nostr+community://`,
         * `lightning:`, and `bitcoin:`.
         */
        internal fun sanitizeAppDeepLinkUri(raw: String?): String? {
            if (raw == null) return null
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            if (trimmed.regionMatches(0, SCHEME_ADMIN_LOGIN, 0, SCHEME_ADMIN_LOGIN.length, ignoreCase = true)) {
                return null
            }
            if (trimmed.regionMatches(0, SCHEME_NOSTR_COMMUNITY, 0, SCHEME_NOSTR_COMMUNITY.length, ignoreCase = true)) {
                return sanitizeNostrCommunityUri(trimmed)
            }
            if (trimmed.regionMatches(0, SCHEME_LIGHTNING, 0, SCHEME_LIGHTNING.length, ignoreCase = true) ||
                trimmed.regionMatches(0, SCHEME_BITCOIN, 0, SCHEME_BITCOIN.length, ignoreCase = true)
            ) {
                return sanitizePaymentDeepLinkUri(trimmed)
            }
            return null
        }

        internal fun isAdminLoginIntent(intent: Intent?): Boolean {
            val raw = intent?.dataString?.trim() ?: return false
            return raw.regionMatches(0, SCHEME_ADMIN_LOGIN, 0, SCHEME_ADMIN_LOGIN.length, ignoreCase = true)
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
                channel?.invokeMethod(EVENT_ON_APP_DEEP_LINK_URI, sanitized)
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
            METHOD_CLEAR_PENDING_URI -> {
                pendingUri = null
                result.success(true)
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
        if (isAdminLoginIntent(intent)) {
            return null
        }
        return sanitizeAppDeepLinkUri(intent.dataString)
    }
}
