package org.kijiji.community.media

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.net.URI
import java.util.Locale

/**
 * Tier-2 Zero-Dependency Android Safe External HTTPS Link Bridge (`org.kijiji.community/external_links`).
 *
 * Security invariants (fail-closed):
 * - Strictly permits ONLY `https://` URLs with a valid public ASCII FQDN (parity with
 *   `AppRuntimeFacade.isValidPublicFqdn` & `ExternalLinkLauncher.sanitizeExternalHttpsUrl`).
 * - Rejects `http://`, `file://`, `content://`, `intent:`, `javascript:`, `tel:`, `sms:`,
 *   `data:`, `blob:`, `vbscript:`, userinfo (`@`), non-443 explicit ports, IPv4/IPv6 literals,
 *   private/reserved suffixes (`localhost`, `.local`, `.internal`, `.arpa`, `.lan`, `.home`,
 *   `.onion`, `.corp`, `.intranet`, `.localdomain`), punycode (`xn--`), control/BiDi/whitespace
 *   characters, backslashes, and URLs longer than 2048 characters.
 * - Launches `Intent(Intent.ACTION_VIEW, Uri.parse(validated))` with `CATEGORY_BROWSABLE` and
 *   `FLAG_ACTIVITY_NEW_TASK`, returning `false` cleanly on `ActivityNotFoundException` or any error.
 */
class ExternalLinkBridge(private val activity: Activity) : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/external_links"
        const val METHOD_OPEN_HTTPS_URL: String = "openHttpsUrl"
        const val MAX_URL_LENGTH: Int = 2048

        private val FORBIDDEN_SUFFIXES: Set<String> = setOf(
            ".localhost",
            ".local",
            ".internal",
            ".arpa",
            ".lan",
            ".home",
            ".onion",
            ".corp",
            ".intranet",
            ".localdomain",
            ".i2p",
        )

        /**
         * Fail-closed public `https://` URL validator shared by [ExternalLinkBridge] and
         * [ClassroomMediaBridge]. Returns canonical `https://<host><suffix>` or `null`.
         */
        internal fun validatePublicHttpsUrl(raw: String?): String? {
            if (raw == null) return null
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > MAX_URL_LENGTH) {
                return null
            }
            if (containsForbiddenUrlChars(trimmed)) {
                return null
            }
            if (!trimmed.regionMatches(0, "https://", 0, 8, ignoreCase = true)) {
                return null
            }

            val afterScheme = trimmed.substring(8)
            val pathSep = indexOfAnyDelimiter(afterScheme)
            val rawAuthority = if (pathSep >= 0) afterScheme.substring(0, pathSep) else afterScheme
            if (rawAuthority.isEmpty() ||
                rawAuthority.contains('@') ||
                rawAuthority.contains('[') ||
                rawAuthority.contains(']') ||
                rawAuthority.contains('%')
            ) {
                return null
            }

            val javaUri: URI = try {
                URI(trimmed)
            } catch (_: Throwable) {
                return null
            }
            val androidUri: Uri = try {
                Uri.parse(trimmed)
            } catch (_: Throwable) {
                return null
            }

            if (javaUri.scheme?.lowercase(Locale.US) != "https" ||
                androidUri.scheme?.lowercase(Locale.US) != "https"
            ) {
                return null
            }
            if (javaUri.userInfo != null ||
                javaUri.rawUserInfo != null ||
                !androidUri.userInfo.isNullOrEmpty()
            ) {
                return null
            }
            if ((javaUri.port != -1 && javaUri.port != 443) ||
                (androidUri.port != -1 && androidUri.port != 443)
            ) {
                return null
            }

            val javaHost = javaUri.host?.lowercase(Locale.US) ?: return null
            val androidHost = androidUri.host?.lowercase(Locale.US) ?: return null
            if (javaHost.isEmpty() || javaHost != androidHost) {
                return null
            }
            if (!isValidPublicFqdn(javaHost)) {
                return null
            }

            val rawAuthorityLower = rawAuthority.lowercase(Locale.US)
            if (rawAuthorityLower != javaHost && rawAuthorityLower != "$javaHost:443") {
                return null
            }

            val suffix = if (pathSep >= 0) afterScheme.substring(pathSep) else ""
            return "https://$javaHost$suffix"
        }

        internal fun isValidPublicFqdn(domain: String): Boolean {
            if (domain.isEmpty() ||
                domain.length > 253 ||
                !domain.contains('.') ||
                domain.startsWith('.') ||
                domain.endsWith('.') ||
                domain.contains(':') ||
                domain == "localhost"
            ) {
                return false
            }
            for (suffix in FORBIDDEN_SUFFIXES) {
                if (domain.endsWith(suffix)) {
                    return false
                }
            }
            for (i in domain.indices) {
                if (domain[i].code > 0x7F) {
                    return false
                }
            }
            val labels = domain.split('.')
            if (labels.size < 2) {
                return false
            }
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
                    if (!ok) {
                        return false
                    }
                }
            }
            val tld = labels.last()
            if (tld.length < 2) {
                return false
            }
            // Pure ASCII alphabetic TLD automatically rejects IPv4 dotted-quad & numeric literals.
            for (ch in tld) {
                if (ch !in 'a'..'z') {
                    return false
                }
            }
            return true
        }

        private fun indexOfAnyDelimiter(value: String): Int {
            for (i in value.indices) {
                when (value[i]) {
                    '/', '?', '#' -> return i
                }
            }
            return -1
        }

        private fun containsForbiddenUrlChars(value: String): Boolean {
            for (ch in value) {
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
                    ch == '\''
                ) {
                    return true
                }
            }
            return false
        }
    }

    private var channel: MethodChannel? = null

    fun register(messenger: BinaryMessenger) {
        val methodChannel = MethodChannel(messenger, CHANNEL_NAME)
        methodChannel.setMethodCallHandler(this)
        channel = methodChannel
    }

    fun dispose() {
        channel?.setMethodCallHandler(null)
        channel = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_OPEN_HTTPS_URL -> {
                val rawUrl: String? = call.argument<String>("url") ?: (call.arguments as? String)
                result.success(openValidatedHttpsUrl(rawUrl))
            }
            else -> result.notImplemented()
        }
    }

    private fun openValidatedHttpsUrl(rawUrl: String?): Boolean {
        val validatedUrl = validatePublicHttpsUrl(rawUrl) ?: return false
        return try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(validatedUrl)).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            activity.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: Throwable) {
            false
        }
    }
}
