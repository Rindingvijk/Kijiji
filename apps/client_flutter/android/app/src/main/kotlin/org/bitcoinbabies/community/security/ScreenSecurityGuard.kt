package org.bitcoinbabies.community.security

import android.view.Window
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel

/**
 * Tier-1 Android screen-capture & task-switcher protection guard (ADR-0002 / SEC-P3-04).
 *
 * Applies `WindowManager.LayoutParams.FLAG_SECURE` by default on Activity launch and fails closed
 * (`enabled = true`) whenever channel arguments are missing or malformed.
 */
object ScreenSecurityGuard {
    const val CHANNEL_NAME: String = "org.bitcoinbabies.community/screen_security"

    fun applyDefaultProtection(window: Window) {
        setFlagSecure(window, enabled = true)
    }

    fun setFlagSecure(window: Window, enabled: Boolean) {
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    fun isFlagSecureEnabled(window: Window): Boolean {
        return (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
    }

    fun bindMethodChannel(messenger: BinaryMessenger, window: Window) {
        MethodChannel(messenger, CHANNEL_NAME).setMethodCallHandler { call, result ->
            when (call.method) {
                "setFlagSecure" -> {
                    val enabled: Boolean = when (val args = call.arguments) {
                        is Boolean -> args
                        is Map<*, *> -> (args["enabled"] as? Boolean) ?: true
                        else -> true
                    }
                    setFlagSecure(window, enabled)
                    result.success(isFlagSecureEnabled(window))
                }
                "isFlagSecureEnabled" -> {
                    result.success(isFlagSecureEnabled(window))
                }
                else -> result.notImplemented()
            }
        }
    }
}
