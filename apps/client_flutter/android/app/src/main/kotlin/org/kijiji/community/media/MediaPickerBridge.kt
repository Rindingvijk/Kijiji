package org.kijiji.community.media

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ContentResolver
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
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
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlin.math.max

/**
 * Tier-1/Tier-2 Zero-Dependency Android Photo Picker bridge (`org.kijiji.community/media_picker`).
 *
 * Security & privacy invariants:
 * - Uses Android Photo Picker (`MediaStore.ACTION_PICK_IMAGES` on API 33+, `Intent.ACTION_GET_CONTENT`
 *   fallback) requiring ZERO storage or media permissions.
 * - Streams selected `content://` `Uri` off the UI thread under a strict 40 MiB raw input cap and
 *   100 MP (`<= 16,384px` per axis) decompression-bomb cap (`MED-04`), running `inJustDecodeBounds`
 *   first and downsampling via `inSampleSize` so peak RAM stays tiny even for 50 MP camera photos.
 * - Normalizes upright EXIF orientation, downscales to `<= 1600px` max side, composites transparent
 *   PNG/WebP bitmaps onto a solid white (`Color.WHITE`) canvas before JPEG re-encoding (`<= 1.8 MiB`)
 *   to strip camera EXIF/GPS metadata without black-alpha corruption, recycles all bitmaps
 *   immediately, and zeroizes temporary buffers. Never writes images to disk or shared storage.
 */
class MediaPickerBridge(private val activity: Activity) : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/media_picker"
        const val METHOD_PICK_IMAGE: String = "pickImage"
        const val REQUEST_CODE_PICK_IMAGE: Int = 0x4B4A

        private const val MAX_RAW_READ_BYTES: Long = 40L * 1024L * 1024L
        private const val PASSTHROUGH_PNG_MAX_BYTES: Int = 1_500_000
        private const val TARGET_ENCODED_MAX_BYTES: Int = 1_800_000
        private const val HARD_OUTPUT_MAX_BYTES: Int = 2 * 1024 * 1024
        private const val MAX_DIMENSION_PX: Int = 1600
        private const val MAX_SOURCE_DIMENSION_PX: Int = 16_384
        private const val MAX_SOURCE_PIXELS: Long = 100_000_000L
        private const val MAX_DECODED_DIMENSION_PX: Int = (MAX_DIMENSION_PX * 2) + 2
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
            ?: data?.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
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
        try {
            // SEC-B1-03: Fail-closed reject non-content URIs (e.g. file:// injection on API < 33).
            if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
                throw PickerValidationException(
                    "IMAGE_URI_REJECTED",
                    "Only content provider images are supported.",
                )
            }
            val declaredLength: Long? = runCatching {
                resolver.openAssetFileDescriptor(uri, "r")?.use { it.length }
            }.getOrNull()
            if (declaredLength == 0L) {
                finishError("IMAGE_EMPTY", "Selected image could not be read.")
                return
            }
            if (declaredLength != null && declaredLength > MAX_RAW_READ_BYTES) {
                throw PickerValidationException(
                    "IMAGE_TOO_LARGE",
                    "Photo is too large to process safely (max 40 MB raw input).",
                )
            }

            val normalized: ByteArray = normalizeImageUri(resolver, uri)
            finishSuccess(normalized)
        } catch (_: RawStreamLimitExceededException) {
            finishError(
                "IMAGE_TOO_LARGE",
                "Photo is too large to process safely (max 40 MB raw input).",
            )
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
        }
    }

    private fun openBoundedStream(
        resolver: ContentResolver,
        uri: Uri,
        maxBytes: Long,
        block: (BoundedInputStream) -> Unit,
    ) {
        val rawStream = resolver.openInputStream(uri)
            ?: throw PickerValidationException("IMAGE_EMPTY", "Selected image could not be read.")
        BoundedInputStream(rawStream, maxBytes).use { bounded ->
            block(bounded)
        }
    }

    private fun normalizeImageUri(
        resolver: ContentResolver,
        uri: Uri,
    ): ByteArray {
        // Pass 1: Stream strictly `inJustDecodeBounds = true` before allocating any pixel buffer.
        val bounds = BitmapFactory.Options().apply {
            inJustDecodeBounds = true
        }
        openBoundedStream(resolver, uri, MAX_RAW_READ_BYTES) { bounded ->
            BitmapFactory.decodeStream(bounded, null, bounds)
            if (bounded.limitExceeded) {
                throw RawStreamLimitExceededException()
            }
            if (bounded.bytesRead == 0L) {
                throw PickerValidationException("IMAGE_EMPTY", "Selected image could not be read.")
            }
        }

        val rawWidth = bounds.outWidth
        val rawHeight = bounds.outHeight
        val mimeType = bounds.outMimeType?.lowercase() ?: ""
        if (rawWidth <= 0 || rawHeight <= 0) {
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
        // MED-04: Enforce 100 MP decompression-bomb pixel cap alongside 16,384px per-axis ceiling.
        if (rawWidth > MAX_SOURCE_DIMENSION_PX ||
            rawHeight > MAX_SOURCE_DIMENSION_PX ||
            rawWidth.toLong() * rawHeight.toLong() > MAX_SOURCE_PIXELS
        ) {
            throw PickerValidationException(
                "IMAGE_TOO_LARGE",
                "Photo resolution is too large to process safely (max 100 MP).",
            )
        }

        // Preserve small PNG transparency verbatim (Dart + Rust strippers remove all metadata).
        if (mimeType == "image/png" &&
            rawWidth <= MAX_DIMENSION_PX &&
            rawHeight <= MAX_DIMENSION_PX
        ) {
            val smallPng = tryReadSmallPngPassthrough(resolver, uri)
            if (smallPng != null) {
                return smallPng
            }
        }

        val exifOrientation: Int = readExifOrientation(resolver, uri)
        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = computeInSampleSize(rawWidth, rawHeight, MAX_DIMENSION_PX)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }

        var decodedBitmap: Bitmap? = null
        openBoundedStream(resolver, uri, MAX_RAW_READ_BYTES) { bounded ->
            val candidate = BitmapFactory.decodeStream(bounded, null, decodeOpts)
            if (bounded.limitExceeded) {
                candidate?.let { if (!it.isRecycled) it.recycle() }
                throw RawStreamLimitExceededException()
            }
            decodedBitmap = candidate
        }
        val decoded: Bitmap = decodedBitmap
            ?: throw PickerValidationException(
                "IMAGE_MALFORMED",
                "Could not decode the selected image safely.",
            )

        var transformed: Bitmap? = null
        try {
            // Fail-closed TOCTOU defense in case a provider returned different dimensions on pass 2.
            if (decoded.width <= 0 || decoded.height <= 0 ||
                decoded.width > MAX_DECODED_DIMENSION_PX || decoded.height > MAX_DECODED_DIMENSION_PX
            ) {
                throw PickerValidationException(
                    "IMAGE_TOO_LARGE",
                    "Selected image exceeded safe memory limits.",
                )
            }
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

    private fun tryReadSmallPngPassthrough(
        resolver: ContentResolver,
        uri: Uri,
    ): ByteArray? {
        var bytes: ByteArray? = null
        val chunk = ByteArray(IO_CHUNK_BYTES)
        try {
            resolver.openInputStream(uri)?.use { stream ->
                val out = ByteArrayOutputStream()
                var total = 0
                while (true) {
                    val read = stream.read(chunk)
                    if (read <= 0) break
                    total += read
                    if (total > PASSTHROUGH_PNG_MAX_BYTES) {
                        return null
                    }
                    out.write(chunk, 0, read)
                }
                bytes = out.toByteArray()
            }
            val candidate = bytes ?: return null
            if (!isPngMagic(candidate)) {
                candidate.fill(0)
                return null
            }
            val pngBounds = BitmapFactory.Options().apply {
                inJustDecodeBounds = true
            }
            BitmapFactory.decodeByteArray(candidate, 0, candidate.size, pngBounds)
            if (pngBounds.outWidth in 1..MAX_DIMENSION_PX &&
                pngBounds.outHeight in 1..MAX_DIMENSION_PX
            ) {
                return candidate
            }
            candidate.fill(0)
            return null
        } finally {
            chunk.fill(0)
        }
    }

    private fun readExifOrientation(resolver: ContentResolver, uri: Uri): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return ExifInterface.ORIENTATION_NORMAL
        }
        return try {
            var orientation = ExifInterface.ORIENTATION_NORMAL
            openBoundedStream(resolver, uri, MAX_RAW_READ_BYTES) { bounded ->
                orientation = ExifInterface(bounded).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
                if (bounded.limitExceeded) {
                    throw RawStreamLimitExceededException()
                }
            }
            orientation
        } catch (ex: RawStreamLimitExceededException) {
            throw ex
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
        var flattened: Bitmap? = null
        try {
            val jpegSource: Bitmap = if (bitmap.hasAlpha()) {
                val opaque = Bitmap.createBitmap(
                    bitmap.width,
                    bitmap.height,
                    Bitmap.Config.ARGB_8888,
                )
                flattened = opaque
                val canvas = Canvas(opaque)
                canvas.drawColor(Color.WHITE)
                canvas.drawBitmap(bitmap, 0f, 0f, null)
                opaque
            } else {
                bitmap
            }

            val qualities = intArrayOf(88, 75, 60)
            var lastBytes: ByteArray? = null
            for (quality in qualities) {
                val out = ByteArrayOutputStream()
                val ok = jpegSource.compress(Bitmap.CompressFormat.JPEG, quality, out)
                if (!ok) {
                    lastBytes?.fill(0)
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
        } finally {
            flattened?.let {
                if (!it.isRecycled) it.recycle()
            }
        }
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

    private class BoundedInputStream(
        private val delegate: InputStream,
        private val maxBytes: Long,
    ) : InputStream() {
        var bytesRead: Long = 0L
            private set
        var limitExceeded: Boolean = false
            private set

        override fun read(): Int {
            val value = delegate.read()
            if (value != -1) {
                account(1L)
            }
            return value
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val count = delegate.read(b, off, len)
            if (count > 0) {
                account(count.toLong())
            }
            return count
        }

        override fun skip(n: Long): Long {
            if (n <= 0L) return 0L
            val skipped = delegate.skip(n)
            if (skipped > 0L) {
                account(skipped)
            }
            return skipped
        }

        override fun available(): Int = delegate.available()

        override fun close() = delegate.close()

        private fun account(delta: Long) {
            bytesRead += delta
            if (bytesRead > maxBytes) {
                limitExceeded = true
                throw RawStreamLimitExceededException()
            }
        }
    }

    private class RawStreamLimitExceededException : IOException()

    private class PickerValidationException(
        val code: String,
        message: String,
    ) : Exception(message)
}
