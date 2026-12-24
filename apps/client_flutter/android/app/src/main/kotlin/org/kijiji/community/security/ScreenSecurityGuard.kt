package org.kijiji.community.security

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.Window
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicLong

/**
 * Tier-1 Android screen-capture, task-switcher & sensitive clipboard protection guard
 * (ADR-0002 / SEC-P3-04).
 *
 * Applies `WindowManager.LayoutParams.FLAG_SECURE` and Android 13+ `setRecentsScreenshotEnabled(false)`
 * by default on Activity launch before `configureFlutterEngine`, fails closed (`enabled = true`)
 * whenever channel arguments are missing or malformed, and marks sensitive clipboard writes with
 * `ClipDescription.EXTRA_IS_SENSITIVE = true` plus sequence-guarded auto-clear.
 */
object ScreenSecurityGuard {
    const val CHANNEL_NAME: String = "org.kijiji.community/screen_security"
    const val METHOD_SET_FLAG_SECURE: String = "setFlagSecure"
    const val METHOD_IS_FLAG_SECURE_ENABLED: String = "isFlagSecureEnabled"
    const val METHOD_COPY_SENSITIVE_TO_CLIPBOARD: String = "copySensitiveToClipboard"

    private const val SENSITIVE_CLIP_LABEL: String = "kijiji_secret"
    private const val EXTRA_IS_SENSITIVE_COMPAT: String = "android.content.extra.IS_SENSITIVE"
    private const val EXTRA_KIJIJI_CLIP_SEQ: String = "org.kijiji.community.extra.CLIP_SEQ"
    private const val DEFAULT_CLIPBOARD_CLEAR_SECONDS: Int = 60
    private const val MIN_CLIPBOARD_CLEAR_SECONDS: Int = 10
    private const val MAX_CLIPBOARD_CLEAR_SECONDS: Int = 300

    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }
    private val clipboardSequence = AtomicLong(0L)
    private val clipboardLock = Any()
    private var pendingClearRunnable: Runnable? = null

    fun applyDefaultProtection(activity: Activity) {
        setFlagSecure(activity, enabled = true)
    }

    fun applyDefaultProtection(window: Window) {
        setFlagSecure(window, enabled = true)
    }

    fun setFlagSecure(activity: Activity, enabled: Boolean) {
        activity.window?.let { setFlagSecure(it, enabled) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            runCatching {
                if (enabled) {
                    activity.setRecentsScreenshotEnabled(false)
                } else {
                    activity.setRecentsScreenshotEnabled(true)
                }
            }
        }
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

    /**
     * Writes sensitive text to the system clipboard with `ClipDescription.EXTRA_IS_SENSITIVE = true`
     * (suppressing Android 13+ visual clipboard overlays and keyboard history) and schedules a
     * main-Looper auto-clear task guarded by a monotonic sequence counter so a newer user copy
     * is never wiped. Never logs or retains the secret text in memory for the timer duration.
     */
    fun copySensitiveToClipboard(
        context: Context,
        text: String,
        autoClearSeconds: Int? = null,
    ): Boolean {
        val appContext = context.applicationContext ?: context
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return false

        val clampedSeconds = (autoClearSeconds ?: DEFAULT_CLIPBOARD_CLEAR_SECONDS)
            .coerceIn(MIN_CLIPBOARD_CLEAR_SECONDS, MAX_CLIPBOARD_CLEAR_SECONDS)
        val expectedSequence = clipboardSequence.incrementAndGet()

        val clip = ClipData.newPlainText(SENSITIVE_CLIP_LABEL, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean(EXTRA_IS_SENSITIVE_COMPAT, true)
                }
                putLong(EXTRA_KIJIJI_CLIP_SEQ, expectedSequence)
            }
            clip.description.extras = extras
        }

        clipboard.setPrimaryClip(clip)

        val clearRunnable = object : Runnable {
            override fun run() {
                synchronized(clipboardLock) {
                    if (pendingClearRunnable === this) {
                        pendingClearRunnable = null
                    }
                }
                if (clipboardSequence.get() != expectedSequence) {
                    return
                }
                runCatching {
                    val manager = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        ?: return
                    if (!shouldClearSensitiveClip(manager, expectedSequence)) {
                        return
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        manager.clearPrimaryClip()
                    } else {
                        manager.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            }
        }

        synchronized(clipboardLock) {
            pendingClearRunnable?.let { mainHandler.removeCallbacks(it) }
            pendingClearRunnable = clearRunnable
            mainHandler.postDelayed(clearRunnable, clampedSeconds * 1000L)
        }
        return true
    }

    private fun shouldClearSensitiveClip(
        clipboard: ClipboardManager,
        expectedSequence: Long,
    ): Boolean {
        if (clipboardSequence.get() != expectedSequence) {
            return false
        }
        val desc: ClipDescription? = runCatching { clipboard.primaryClipDescription }.getOrNull()
        if (desc != null) {
            val labelMatches = desc.label?.toString() == SENSITIVE_CLIP_LABEL
            val sequenceMatches = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                desc.extras?.getLong(EXTRA_KIJIJI_CLIP_SEQ, -1L) == expectedSequence
            } else {
                true
            }
            return labelMatches && sequenceMatches
        }
        // On Android 10+ (API 29+), background apps cannot read primaryClipDescription (returns null).
        // If our monotonic sequence is still current, clear so a copied seed/nsec does not linger
        // after switching apps to paste it; on API < 29, null means the clipboard is already empty.
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
    }

    fun bindMethodChannel(messenger: BinaryMessenger, activity: Activity) {
        val activityRef = WeakReference(activity)
        val appContext = activity.applicationContext ?: activity
        MethodChannel(messenger, CHANNEL_NAME).setMethodCallHandler { call, result ->
            when (call.method) {
                METHOD_SET_FLAG_SECURE -> {
                    val enabled = parseEnabledArgument(call)
                    val currentActivity = activityRef.get()
                    if (currentActivity != null) {
                        setFlagSecure(currentActivity, enabled)
                        result.success(currentActivity.window?.let { isFlagSecureEnabled(it) } ?: false)
                    } else {
                        result.success(false)
                    }
                }
                METHOD_IS_FLAG_SECURE_ENABLED -> {
                    val enabled = activityRef.get()?.window?.let { isFlagSecureEnabled(it) } ?: false
                    result.success(enabled)
                }
                METHOD_COPY_SENSITIVE_TO_CLIPBOARD -> {
                    handleCopySensitiveToClipboard(appContext, call, result)
                }
                else -> result.notImplemented()
            }
        }
    }

    fun bindMethodChannel(messenger: BinaryMessenger, window: Window) {
        val windowRef = WeakReference(window)
        val appContext = window.context.applicationContext ?: window.context
        MethodChannel(messenger, CHANNEL_NAME).setMethodCallHandler { call, result ->
            when (call.method) {
                METHOD_SET_FLAG_SECURE -> {
                    val enabled = parseEnabledArgument(call)
                    val currentWindow = windowRef.get()
                    if (currentWindow != null) {
                        setFlagSecure(currentWindow, enabled)
                        result.success(isFlagSecureEnabled(currentWindow))
                    } else {
                        result.success(false)
                    }
                }
                METHOD_IS_FLAG_SECURE_ENABLED -> {
                    val enabled = windowRef.get()?.let { isFlagSecureEnabled(it) } ?: false
                    result.success(enabled)
                }
                METHOD_COPY_SENSITIVE_TO_CLIPBOARD -> {
                    handleCopySensitiveToClipboard(appContext, call, result)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun parseEnabledArgument(call: MethodCall): Boolean {
        return when (val args = call.arguments) {
            is Boolean -> args
            is Map<*, *> -> (args["enabled"] as? Boolean) ?: true
            else -> true
        }
    }

    private fun handleCopySensitiveToClipboard(
        appContext: Context,
        call: MethodCall,
        result: MethodChannel.Result,
    ) {
        val args = call.arguments as? Map<*, *>
        val text = args?.get("text") as? String
        if (text.isNullOrEmpty()) {
            result.error(
                "INVALID_ARGUMENT",
                "Sensitive clipboard text is required.",
                null,
            )
            return
        }
        val autoClearSeconds = (args["autoClearSeconds"] as? Number)?.toInt()
        val copied = runCatching {
            copySensitiveToClipboard(appContext, text, autoClearSeconds)
        }.getOrDefault(false)
        if (copied) {
            result.success(true)
        } else {
            result.error(
                "CLIPBOARD_UNAVAILABLE",
                "System clipboard is unavailable.",
                null,
            )
        }
    }
}
