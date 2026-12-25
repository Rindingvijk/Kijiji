package org.kijiji.community.media

import android.media.AudioAttributes
import android.media.MediaPlayer
import android.net.Uri
import android.os.Build
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.net.URI
import java.util.Locale

/**
 * Tier-2 Zero-Dependency Android Classroom Audio Bridge (`org.kijiji.community/classroom_media`).
 *
 * Wraps Android's built-in [MediaPlayer] with fail-closed HTTPS public-FQDN + pinned Blossom
 * origin/path validation (`^/blossom/[0-9a-f]{64}$`), race-safe `playWhenReady` / seek-during-prepare
 * / completion state tracking (`CR-SC-01`, `SEC-SC-02`), clamped playback speed (`0.5f..=2.0f`),
 * and guaranteed resource cleanup in [dispose] (`MainActivity.onDestroy`).
 */
class ClassroomMediaBridge : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/classroom_media"
        const val METHOD_PLAY: String = "play"
        const val METHOD_PAUSE: String = "pause"
        const val METHOD_SEEK: String = "seek"
        const val METHOD_SET_PLAYBACK_RATE: String = "setPlaybackRate"
        const val METHOD_STOP: String = "stop"
        const val METHOD_GET_POSITION_MS: String = "getPositionMs"

        private const val MIN_PLAYBACK_RATE: Float = 0.5f
        private const val MAX_PLAYBACK_RATE: Float = 2.0f
        private val PINNED_BLOSSOM_PATH_REGEX: Regex = Regex("^/blossom/[0-9a-f]{64}$")

        /**
         * Enforces strict native origin + SHA-256 Blossom path pinning (`SEC-SC-02`):
         * - Both [rawUrl] and [rawAllowedOrigin] must pass [ExternalLinkBridge.validatePublicHttpsUrl].
         * - [rawAllowedOrigin] must have no query, no fragment, and empty or `/` path.
         * - [rawUrl] must match the origin's host case-insensitively, have empty query/fragment,
         *   and match `^/blossom/[0-9a-f]{64}$` under both `java.net.URI` and `android.net.Uri`.
         */
        internal fun validatePinnedBlossomAudioUrl(
            rawUrl: String?,
            rawAllowedOrigin: String?,
        ): String? {
            val canonicalUrl = ExternalLinkBridge.validatePublicHttpsUrl(rawUrl) ?: return null
            val canonicalOrigin =
                ExternalLinkBridge.validatePublicHttpsUrl(rawAllowedOrigin) ?: return null

            val urlUri: URI = try {
                URI(canonicalUrl)
            } catch (_: Throwable) {
                return null
            }
            val originUri: URI = try {
                URI(canonicalOrigin)
            } catch (_: Throwable) {
                return null
            }
            val androidUrlUri: Uri = try {
                Uri.parse(canonicalUrl)
            } catch (_: Throwable) {
                return null
            }

            if (originUri.rawQuery != null || originUri.rawFragment != null) {
                return null
            }
            val originPath = originUri.rawPath ?: ""
            if (originPath.isNotEmpty() && originPath != "/") {
                return null
            }

            if (urlUri.rawQuery != null ||
                urlUri.rawFragment != null ||
                androidUrlUri.query != null ||
                androidUrlUri.fragment != null
            ) {
                return null
            }

            val urlHost = urlUri.host?.lowercase(Locale.US) ?: return null
            val originHost = originUri.host?.lowercase(Locale.US) ?: return null
            if (!urlHost.equals(originHost, ignoreCase = true)) {
                return null
            }

            val rawPath = urlUri.rawPath ?: return null
            val androidPath = androidUrlUri.path ?: return null
            if (rawPath != androidPath || !PINNED_BLOSSOM_PATH_REGEX.matches(rawPath)) {
                return null
            }

            return "https://$urlHost$rawPath"
        }
    }

    private var channel: MethodChannel? = null
    private var mediaPlayer: MediaPlayer? = null
    private var currentUrl: String? = null
    private var isPrepared: Boolean = false
    private var playWhenReady: Boolean = false
    private var isCompleted: Boolean = false
    private var isDisposed: Boolean = false
    private var playbackRate: Float = 1.0f
    private var lastPositionMs: Int = 0
    private var pendingPrepareResult: MethodChannel.Result? = null

    fun register(messenger: BinaryMessenger) {
        isDisposed = false
        val methodChannel = MethodChannel(messenger, CHANNEL_NAME)
        methodChannel.setMethodCallHandler(this)
        channel = methodChannel
    }

    fun dispose() {
        isDisposed = true
        playWhenReady = false
        channel?.setMethodCallHandler(null)
        channel = null
        completePendingPrepareError("BRIDGE_DISPOSED", "Classroom audio bridge disposed.")
        releasePlayerLocked()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        if (isDisposed) {
            result.error("BRIDGE_DISPOSED", "Classroom audio bridge is no longer active.", null)
            return
        }
        when (call.method) {
            METHOD_PLAY -> handlePlay(call, result)
            METHOD_PAUSE -> handlePause(result)
            METHOD_SEEK -> handleSeek(call, result)
            METHOD_SET_PLAYBACK_RATE -> handleSetPlaybackRate(call, result)
            METHOD_STOP -> handleStop(result)
            METHOD_GET_POSITION_MS -> handleGetPositionMs(result)
            else -> result.notImplemented()
        }
    }

    private fun handlePlay(call: MethodCall, result: MethodChannel.Result) {
        val rawUrl: String? = call.argument<String>("url")
        val rawAllowedOrigin: String? = call.argument<String>("allowedOrigin")

        if (ExternalLinkBridge.validatePublicHttpsUrl(rawUrl) == null) {
            result.error(
                "INVALID_AUDIO_URL",
                "Audio URL must be a valid public HTTPS address.",
                null,
            )
            return
        }
        val validatedUrl: String? = validatePinnedBlossomAudioUrl(rawUrl, rawAllowedOrigin)
        if (validatedUrl == null) {
            result.error(
                "URL_NOT_PINNED",
                "Audio URL must match the active community's pinned Blossom origin.",
                null,
            )
            return
        }

        val requestedPosMs: Int = (call.argument<Number>("positionMs")?.toInt() ?: 0).coerceAtLeast(0)
        val requestedRate: Float = (call.argument<Number>("rate")?.toFloat() ?: playbackRate)
            .let { if (it.isFinite()) it.coerceIn(MIN_PLAYBACK_RATE, MAX_PLAYBACK_RATE) else 1.0f }
        playbackRate = requestedRate

        val existing = mediaPlayer
        if (existing != null && isPrepared && currentUrl == validatedUrl) {
            try {
                playWhenReady = true
                val wasCompleted = isCompleted
                isCompleted = false
                val dur = runCatching { existing.duration }.getOrDefault(0).coerceAtLeast(0)
                if (requestedPosMs > 0 || wasCompleted) {
                    val target = if (dur > 0) requestedPosMs.coerceAtMost(dur) else requestedPosMs
                    existing.seekTo(target)
                    lastPositionMs = target
                }
                applyPlaybackRateLocked(existing, playbackRate, resumeIfNeeded = true)
                if (!existing.isPlaying) {
                    existing.start()
                }
                val pos = if (requestedPosMs > 0 || wasCompleted) {
                    lastPositionMs
                } else {
                    runCatching { existing.currentPosition }.getOrDefault(lastPositionMs).coerceAtLeast(0)
                }
                lastPositionMs = pos
                result.success(
                    mapOf(
                        "playing" to true,
                        "positionMs" to lastPositionMs,
                        "durationMs" to dur,
                    ),
                )
            } catch (_: Throwable) {
                releasePlayerLocked()
                result.error("MEDIA_PLAY_FAILED", "Could not resume audio playback.", null)
            }
            return
        }

        completePendingPrepareError("PLAY_SUPERSEDED", "Replaced by a newer playback request.")
        releasePlayerLocked()

        val player = MediaPlayer()
        mediaPlayer = player
        currentUrl = validatedUrl
        isPrepared = false
        isCompleted = false
        playWhenReady = true
        lastPositionMs = requestedPosMs
        pendingPrepareResult = result

        try {
            player.setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build(),
            )
            player.setOnPreparedListener { mp ->
                if (isDisposed || mp !== mediaPlayer) {
                    runCatching { mp.release() }
                    return@setOnPreparedListener
                }
                isPrepared = true
                isCompleted = false
                try {
                    val dur = runCatching { mp.duration }.getOrDefault(0).coerceAtLeast(0)
                    val targetPos = if (dur > 0) {
                        lastPositionMs.coerceIn(0, dur)
                    } else {
                        lastPositionMs.coerceAtLeast(0)
                    }
                    if (targetPos > 0) {
                        mp.seekTo(targetPos)
                    }
                    lastPositionMs = targetPos
                    val shouldPlay = playWhenReady
                    applyPlaybackRateLocked(mp, playbackRate, resumeIfNeeded = shouldPlay)
                    if (shouldPlay) {
                        if (!mp.isPlaying) {
                            mp.start()
                        }
                    } else if (mp.isPlaying) {
                        mp.pause()
                    }
                    completePendingPrepareSuccess(
                        mapOf(
                            "playing" to shouldPlay,
                            "positionMs" to lastPositionMs,
                            "durationMs" to dur,
                        ),
                    )
                } catch (_: Throwable) {
                    releasePlayerLocked()
                    completePendingPrepareError(
                        "MEDIA_PLAY_FAILED",
                        "Audio could not be started on this device.",
                    )
                }
            }
            player.setOnCompletionListener { mp ->
                if (mp === mediaPlayer && !isDisposed) {
                    isCompleted = true
                    playWhenReady = false
                    val dur = runCatching { mp.duration }.getOrDefault(lastPositionMs)
                    if (dur > 0) {
                        lastPositionMs = dur
                    }
                }
            }
            player.setOnErrorListener { mp, _, _ ->
                if (mp === mediaPlayer) {
                    releasePlayerLocked()
                    completePendingPrepareError(
                        "MEDIA_ERROR",
                        "Audio stream is temporarily unavailable.",
                    )
                }
                true
            }
            player.setDataSource(validatedUrl)
            player.prepareAsync()
        } catch (_: Throwable) {
            releasePlayerLocked()
            completePendingPrepareError(
                "MEDIA_PREPARE_FAILED",
                "Audio stream could not be opened.",
            )
        }
    }

    private fun handlePause(result: MethodChannel.Result) {
        // Always clear playWhenReady even while buffering/preparing (`CR-SC-01`).
        playWhenReady = false
        val player = mediaPlayer
        if (player != null && isPrepared) {
            runCatching {
                if (player.isPlaying) {
                    player.pause()
                }
                if (!isCompleted) {
                    lastPositionMs = player.currentPosition.coerceAtLeast(0)
                }
            }
        }
        result.success(true)
    }

    private fun handleSeek(call: MethodCall, result: MethodChannel.Result) {
        val requestedMs = (call.argument<Number>("positionMs")?.toInt() ?: 0).coerceAtLeast(0)
        isCompleted = false
        val player = mediaPlayer
        if (player != null && isPrepared) {
            val applied = runCatching {
                val dur = player.duration
                val target = if (dur > 0) requestedMs.coerceAtMost(dur) else requestedMs
                player.seekTo(target)
                target
            }.getOrDefault(requestedMs)
            lastPositionMs = applied
            result.success(applied)
            return
        }
        lastPositionMs = requestedMs
        result.success(requestedMs)
    }

    private fun handleSetPlaybackRate(call: MethodCall, result: MethodChannel.Result) {
        val rawRate = call.argument<Number>("rate")?.toFloat() ?: 1.0f
        val clamped = if (rawRate.isFinite()) {
            rawRate.coerceIn(MIN_PLAYBACK_RATE, MAX_PLAYBACK_RATE)
        } else {
            1.0f
        }
        playbackRate = clamped
        val player = mediaPlayer
        if (player != null && isPrepared) {
            applyPlaybackRateLocked(player, clamped, resumeIfNeeded = false)
        }
        result.success(clamped.toDouble())
    }

    private fun handleStop(result: MethodChannel.Result) {
        playWhenReady = false
        isCompleted = false
        completePendingPrepareError("PLAY_STOPPED", "Playback stopped.")
        releasePlayerLocked()
        lastPositionMs = 0
        result.success(true)
    }

    private fun handleGetPositionMs(result: MethodChannel.Result) {
        if (isCompleted) {
            result.success(lastPositionMs)
            return
        }
        val player = mediaPlayer
        if (player != null && isPrepared) {
            val pos = runCatching { player.currentPosition }.getOrDefault(lastPositionMs)
            lastPositionMs = pos.coerceAtLeast(0)
        }
        result.success(lastPositionMs)
    }

    private fun applyPlaybackRateLocked(
        player: MediaPlayer,
        rate: Float,
        resumeIfNeeded: Boolean,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return
        }
        val wasPlaying = runCatching { player.isPlaying }.getOrDefault(false)
        runCatching {
            val params = player.playbackParams
            params.speed = rate
            player.playbackParams = params
            if (!wasPlaying && !resumeIfNeeded && player.isPlaying) {
                player.pause()
            }
        }
    }

    private fun releasePlayerLocked() {
        val wasPrepared = isPrepared
        val existing = mediaPlayer
        mediaPlayer = null
        currentUrl = null
        isPrepared = false
        isCompleted = false
        playWhenReady = false
        if (existing != null) {
            runCatching {
                existing.setOnPreparedListener(null)
                existing.setOnErrorListener(null)
                existing.setOnCompletionListener(null)
                if (wasPrepared && existing.isPlaying) {
                    existing.stop()
                }
            }
            runCatching { existing.reset() }
            runCatching { existing.release() }
        }
    }

    private fun completePendingPrepareSuccess(payload: Any?) {
        val pending = pendingPrepareResult ?: return
        pendingPrepareResult = null
        pending.success(payload)
    }

    private fun completePendingPrepareError(code: String, message: String) {
        val pending = pendingPrepareResult ?: return
        pendingPrepareResult = null
        pending.error(code, message, null)
    }
}
