package org.kijiji.community.media

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ContentResolver
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlin.math.max

/**
 * Tier-1/Tier-2 Zero-Dependency Android Photo Picker bridge (`org.kijiji.community/media_picker`).
 *
 * Security & privacy invariants:
 * - Uses Android Photo Picker (`MediaStore.ACTION_PICK_IMAGES` on API 33+, `Intent.ACTION_GET_CONTENT`
 *   fallback) requiring ZERO storage or media permissions.
 * - Reads selected `Uri` off the UI thread with a strict 15 MiB ceiling to prevent OOM.
 * - Normalizes upright EXIF orientation, downscales to `<= 1600px` max side, re-encodes large photos
 *   to JPEG (`<= 1.8 MiB`) to strip camera EXIF/GPS metadata, recycles all bitmaps immediately, and
 *   zeroizes temporary raw byte buffers. Never writes images to disk or shared external storage.
 */
class MediaPickerBridge(private val activity: Activity) : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/media_picker"
        const val METHOD_PICK_IMAGE: String = "pickImage"
        const val REQUEST_CODE_PICK_IMAGE: Int = 0x4B4A

        private const val MAX_RAW_READ_BYTES: Int = 15 * 1024 * 1024
        private const val PASSTHROUGH_PNG_MAX_BYTES: Int = 1_500_000
        private const val TARGET_ENCODED_MAX_BYTES: Int = 1_800_000
        private const val HARD_OUTPUT_MAX_BYTES: Int = 2 * 1024 * 1024
        private const val MAX_DIMENSION_PX: Int = 1600
        private const val MAX_SOURCE_DIMENSION_PX: Int = 16_384
        private const val IO_CHUNK_BYTES: Int = 32 * 1024
    }

    private val mainHandler: Handler = Handler(Looper.getMainLooper())
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "kijiji-media-picker-io").apply { isDaemon = true }
    }

    private val lock = Any()
    private var pendingResult: MethodChannel.Result? = null
    private var channel: MethodChannel? = null

    fun register(messenger: BinaryMessenger) {
        val methodChannel = MethodChannel(messenger, CHANNEL_NAME)
        methodChannel.setMethodCallHandler(this)
        channel = methodChannel
    }

    fun dispose() {
        channel?.setMethodCallHandler(null)
        channel = null
        val dangling: MethodChannel.Result? = synchronized(lock) {
            val current = pendingResult
            pendingResult = null
            current
        }
        if (dangling != null) {
            mainHandler.post { dangling.success(null) }
        }
        ioExecutor.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_PICK_IMAGE -> launchImagePicker(result)
            else -> result.notImplemented()
        }
    }

    @Suppress("DEPRECATION")
    private fun launchImagePicker(result: MethodChannel.Result) {
        synchronized(lock) {
            if (pendingResult != null) {
                result.error(
                    "PICKER_BUSY",
                    "Another photo picker session is already active.",
                    null,
                )
                return
            }
            pendingResult = result
        }

        try {
            val intent: Intent = buildPickerIntent(preferAndroidPhotoPicker = true)
            activity.startActivityForResult(intent, REQUEST_CODE_PICK_IMAGE)
        } catch (_: ActivityNotFoundException) {
            try {
                val fallback: Intent = buildPickerIntent(preferAndroidPhotoPicker = false)
                activity.startActivityForResult(fallback, REQUEST_CODE_PICK_IMAGE)
            } catch (_: Throwable) {
                finishError(
                    "PICKER_UNAVAILABLE",
                    "No compatible photo picker is available on this device.",
                )
            }
        } catch (_: Throwable) {
            finishError(
                "PICKER_LAUNCH_FAILED",
                "Unable to open the device photo picker.",
            )
        }
    }

    private fun buildPickerIntent(preferAndroidPhotoPicker: Boolean): Intent {
        if (preferAndroidPhotoPicker && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return Intent(MediaStore.ACTION_PICK_IMAGES).apply {
                type = "image/*"
            }
        }
        return Intent(Intent.ACTION_GET_CONTENT).apply {
            type = "image/*"
            addCategory(Intent.CATEGORY_OPENABLE)
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != REQUEST_CODE_PICK_IMAGE) {
            return false
        }

        if (resultCode != Activity.RESULT_OK) {
            finishSuccess(null)
            return true
        }

        val uri: Uri? = data?.data
        if (uri == null) {
            finishSuccess(null)
            return true
        }

        val resolver = activity.applicationContext.contentResolver
        ioExecutor.execute {
            processSelectedUri(resolver, uri)
        }
        return true
    }

    private fun processSelectedUri(
        resolver: ContentResolver,
        uri: Uri,
    ) {
        var rawBytes: ByteArray? = null
        try {
            // SEC-B1-03: Fail-closed reject non-content URIs (e.g. file:// injection on API < 33).
            if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
                throw PickerValidationException(
                    "IMAGE_URI_REJECTED",
                    "Only content provider images are supported.",
                )
            }
            rawBytes = readBoundedBytes(resolver, uri)
            if (rawBytes == null || rawBytes.isEmpty()) {
                finishError("IMAGE_EMPTY", "Selected image could not be read.")
                return
            }

            val normalized: ByteArray = normalizeImageBytes(rawBytes)
            finishSuccess(normalized)
        } catch (ex: PickerValidationException) {
            finishError(ex.code, ex.message ?: "Selected image failed validation.")
        } catch (_: OutOfMemoryError) {
            finishError(
                "IMAGE_TOO_LARGE",
                "Selected image exceeded safe memory limits.",
            )
        } catch (_: Throwable) {
            finishError(
                "IMAGE_MALFORMED",
                "Could not safely process the selected image.",
            )
        } finally {
            rawBytes?.fill(0)
        }
    }

    private fun readBoundedBytes(
        resolver: android.content.ContentResolver,
        uri: Uri,
    ): ByteArray? {
        resolver.openInputStream(uri)?.use { stream ->
            val out = ByteArrayOutputStream()
            val chunk = ByteArray(IO_CHUNK_BYTES)
            var total = 0
            try {
                while (true) {
                    val read = stream.read(chunk)
                    if (read <= 0) break
                    total += read
                    if (total > MAX_RAW_READ_BYTES) {
                        throw PickerValidationException(
                            "IMAGE_TOO_LARGE",
                            "Photo is too large to process safely (max 15 MB raw input).",
                        )
                    }
                    out.write(chunk, 0, read)
                }
                return out.toByteArray()
            } finally {
                chunk.fill(0)
            }
        }
        return null
    }

    private fun normalizeImageBytes(rawBytes: ByteArray): ByteArray {
        val bounds = BitmapFactory.Options().apply {
            inJustDecodeBounds = true
        }
        BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, bounds)

        val srcWidth = bounds.outWidth
        val srcHeight = bounds.outHeight
        val mimeType = bounds.outMimeType?.lowercase() ?: ""
        if (srcWidth <= 0 || srcHeight <= 0 ||
            srcWidth > MAX_SOURCE_DIMENSION_PX || srcHeight > MAX_SOURCE_DIMENSION_PX
        ) {
            throw PickerValidationException(
                "IMAGE_FORMAT_UNSUPPORTED",
                "Only JPEG, PNG, WebP, and HEIC photos are supported.",
            )
        }
        if (mimeType == "image/gif") {
            throw PickerValidationException(
                "IMAGE_FORMAT_UNSUPPORTED",
                "Only JPEG, PNG, and WebP photos are supported.",
            )
        }

        // Preserve small PNG transparency verbatim (Dart + Rust strippers remove all metadata).
        if (isPngMagic(rawBytes) &&
            rawBytes.size <= PASSTHROUGH_PNG_MAX_BYTES &&
            srcWidth <= MAX_DIMENSION_PX &&
            srcHeight <= MAX_DIMENSION_PX
        ) {
            return rawBytes.copyOf()
        }

        val exifOrientation: Int = readExifOrientation(rawBytes)
        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = computeInSampleSize(srcWidth, srcHeight, MAX_DIMENSION_PX)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }

        val decoded: Bitmap = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts)
            ?: throw PickerValidationException(
                "IMAGE_MALFORMED",
                "Could not decode the selected image safely.",
            )

        var transformed: Bitmap? = null
        try {
            val working: Bitmap = applyOrientationAndScale(decoded, exifOrientation)
            if (working !== decoded) {
                transformed = working
            }
            return compressJpegBounded(working)
        } finally {
            transformed?.let {
                if (!it.isRecycled) it.recycle()
            }
            if (!decoded.isRecycled) {
                decoded.recycle()
            }
        }
    }

    private fun readExifOrientation(rawBytes: ByteArray): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return ExifInterface.ORIENTATION_NORMAL
        }
        return try {
            ExifInterface(ByteArrayInputStream(rawBytes)).getAttributeInt(
                ExifInterface.TAG_ORIENTATION,
                ExifInterface.ORIENTATION_NORMAL,
            )
        } catch (_: Throwable) {
            ExifInterface.ORIENTATION_NORMAL
        }
    }

    private fun computeInSampleSize(width: Int, height: Int, maxSide: Int): Int {
        var sampleSize = 1
        while ((width / (sampleSize * 2)) >= maxSide ||
            (height / (sampleSize * 2)) >= maxSide
        ) {
            sampleSize *= 2
        }
        return max(1, sampleSize)
    }

    private fun applyOrientationAndScale(source: Bitmap, orientation: Int): Bitmap {
        val maxSide = max(source.width, source.height)
        val scale: Float = if (maxSide > MAX_DIMENSION_PX) {
            MAX_DIMENSION_PX.toFloat() / maxSide.toFloat()
        } else {
            1.0f
        }

        val matrix = Matrix()
        var needsTransform = scale < 1.0f
        if (scale < 1.0f) {
            matrix.postScale(scale, scale)
        }

        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> {
                matrix.postRotate(90f)
                needsTransform = true
            }
            ExifInterface.ORIENTATION_ROTATE_180 -> {
                matrix.postRotate(180f)
                needsTransform = true
            }
            ExifInterface.ORIENTATION_ROTATE_270 -> {
                matrix.postRotate(270f)
                needsTransform = true
            }
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> {
                matrix.postScale(-1f, 1f)
                needsTransform = true
            }
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> {
                matrix.postScale(1f, -1f)
                needsTransform = true
            }
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.postRotate(90f)
                matrix.postScale(-1f, 1f)
                needsTransform = true
            }
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.postRotate(270f)
                matrix.postScale(-1f, 1f)
                needsTransform = true
            }
            else -> Unit
        }

        if (!needsTransform) {
            return source
        }
        return Bitmap.createBitmap(source, 0, 0, source.width, source.height, matrix, true)
    }

    private fun compressJpegBounded(bitmap: Bitmap): ByteArray {
        val qualities = intArrayOf(88, 75, 60)
        var lastBytes: ByteArray? = null
        for (quality in qualities) {
            val out = ByteArrayOutputStream()
            val ok = bitmap.compress(Bitmap.CompressFormat.JPEG, quality, out)
            if (!ok) {
                throw PickerValidationException(
                    "IMAGE_MALFORMED",
                    "Could not encode the selected image safely.",
                )
            }
            val encoded = out.toByteArray()
            if (encoded.size <= TARGET_ENCODED_MAX_BYTES) {
                lastBytes?.fill(0)
                return encoded
            }
            lastBytes?.fill(0)
            lastBytes = encoded
        }
        val finalBytes = lastBytes
        if (finalBytes != null && finalBytes.size <= HARD_OUTPUT_MAX_BYTES) {
            return finalBytes
        }
        finalBytes?.fill(0)
        throw PickerValidationException(
            "IMAGE_TOO_LARGE",
            "Photo is too large even after compression. Please choose a smaller image.",
        )
    }

    private fun isPngMagic(bytes: ByteArray): Boolean {
        if (bytes.size < 8) return false
        return bytes[0] == 0x89.toByte() &&
            bytes[1] == 0x50.toByte() &&
            bytes[2] == 0x4E.toByte() &&
            bytes[3] == 0x47.toByte() &&
            bytes[4] == 0x0D.toByte() &&
            bytes[5] == 0x0A.toByte() &&
            bytes[6] == 0x1A.toByte() &&
            bytes[7] == 0x0A.toByte()
    }

    private fun finishSuccess(bytes: ByteArray?) {
        val callback: MethodChannel.Result = takePendingResult() ?: return
        mainHandler.post { callback.success(bytes) }
    }

    private fun finishError(code: String, message: String) {
        val callback: MethodChannel.Result = takePendingResult() ?: return
        mainHandler.post { callback.error(code, message, null) }
    }

    private fun takePendingResult(): MethodChannel.Result? = synchronized(lock) {
        val current = pendingResult
        pendingResult = null
        current
    }

    private class PickerValidationException(
        val code: String,
        message: String,
    ) : Exception(message)
}
