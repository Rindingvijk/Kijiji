package org.kijiji.community.security

import android.annotation.TargetApi
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.lang.ref.WeakReference
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Tier-1 Hardware-Backed `BIOMETRIC_STRONG` Spend-PIN Bridge (`org.kijiji.community/biometric_auth`,
 * `ADR-0002` Sprint J Addendum, `SEC-SJ-01`, `DC-SJ-01`).
 *
 * Security invariants (fail-closed):
 * - Strictly `BiometricManager.Authenticators.BIOMETRIC_STRONG` ONLY (NEVER `BIOMETRIC_WEAK`,
 *   NEVER `DEVICE_CREDENTIAL` bypass) bound via `BiometricPrompt.CryptoObject` to a per-slot
 *   `AndroidKeyStore` 256-bit `AES/GCM/NoPadding` key (`personal` | `shop`).
 * - Enforces hardware-backed key verification via `KeyInfo` (`isInsideSecureHardware` on API 24-30;
 *   `SECURITY_LEVEL_TRUSTED_ENVIRONMENT | SECURITY_LEVEL_STRONGBOX` on API 31+; software-only
 *   keystores are deleted and rejected fail-closed).
 * - Binds `cipher.updateAAD("org.kijiji.community:biopin:<slot>:v1")` on BOTH encrypt and decrypt
 *   inside `onAuthenticationSucceeded`, persists `[0x01 | iv(12) | ct+tag]` atomically (`0600`,
 *   symlink-checked) in `Context.noBackupFilesDir`, transports PIN strictly as zeroizable
 *   `ByteArray` (`0` immutable `String` PIN variables), and auto-wipes on `KeyPermanentlyInvalidatedException`.
 */
class BiometricAuthBridge(activity: FragmentActivity) : MethodChannel.MethodCallHandler {
    companion object {
        const val CHANNEL_NAME: String = "org.kijiji.community/biometric_auth"
        const val METHOD_IS_BIOMETRIC_AVAILABLE: String = "isBiometricAvailable"
        const val METHOD_HAS_ENROLLED_BIOMETRIC_PIN: String = "hasEnrolledBiometricPin"
        const val METHOD_ENROLL_BIOMETRIC_PIN: String = "enrollBiometricPin"
        const val METHOD_UNLOCK_BIOMETRIC_PIN: String = "unlockBiometricPin"
        const val METHOD_WIPE_BIOMETRIC_PIN: String = "wipeBiometricPin"

        const val SLOT_PERSONAL: String = "personal"
        const val SLOT_SHOP: String = "shop"

        const val ERROR_BIOMETRIC_UNAVAILABLE: String = "BIOMETRIC_UNAVAILABLE"
        const val ERROR_BIOMETRIC_HARDWARE_UNAVAILABLE: String = "BIOMETRIC_HARDWARE_UNAVAILABLE"
        const val ERROR_BIOMETRIC_NOT_ENROLLED: String = "BIOMETRIC_NOT_ENROLLED"
        const val ERROR_BIOMETRIC_INVALIDATED: String = "BIOMETRIC_INVALIDATED"
        const val ERROR_BIOMETRIC_CANCELED: String = "BIOMETRIC_CANCELED"
        const val ERROR_BIOMETRIC_LOCKED_OUT: String = "BIOMETRIC_LOCKED_OUT"
        const val ERROR_BIOMETRIC_BUSY: String = "BIOMETRIC_BUSY"
        const val ERROR_BIOMETRIC_FAILED: String = "BIOMETRIC_FAILED"
        const val ERROR_INVALID_ARGUMENT: String = "INVALID_ARGUMENT"

        private const val KEYSTORE_PROVIDER: String = "AndroidKeyStore"
        private const val CIPHER_TRANSFORMATION: String = "AES/GCM/NoPadding"
        private const val KEY_SIZE_BITS: Int = 256
        private const val BLOB_VERSION_V1: Byte = 0x01
        private const val GCM_IV_LEN_BYTES: Int = 12
        private const val GCM_TAG_LEN_BYTES: Int = 16
        private const val GCM_TAG_LEN_BITS: Int = 128
        private const val MIN_PIN_LEN: Int = 4
        private const val MAX_PIN_LEN: Int = 12
        private const val MIN_BLOB_LEN: Int = 1 + GCM_IV_LEN_BYTES + MIN_PIN_LEN + GCM_TAG_LEN_BYTES
        private const val MAX_BLOB_LEN: Int = 1 + GCM_IV_LEN_BYTES + MAX_PIN_LEN + GCM_TAG_LEN_BYTES
        private const val MAX_PROMPT_TEXT_LEN: Int = 160

        internal fun normalizeSlot(raw: Any?): String? {
            val s = when (raw) {
                is String -> raw.trim()
                is Map<*, *> -> (raw["slot"] as? String)?.trim()
                else -> null
            } ?: return null
            return when (s) {
                SLOT_PERSONAL, SLOT_SHOP -> s
                else -> null
            }
        }

        internal fun keyAliasForSlot(slot: String): String = when (slot) {
            SLOT_PERSONAL -> KeystoreVaultBridge.BIOMETRIC_KEY_ALIAS_PERSONAL
            SLOT_SHOP -> KeystoreVaultBridge.BIOMETRIC_KEY_ALIAS_SHOP
            else -> throw IllegalArgumentException("Unsupported slot")
        }

        internal fun blobFilenameForSlot(slot: String): String = when (slot) {
            SLOT_PERSONAL -> KeystoreVaultBridge.BIOMETRIC_PIN_FILENAME_PERSONAL
            SLOT_SHOP -> KeystoreVaultBridge.BIOMETRIC_PIN_FILENAME_SHOP
            else -> throw IllegalArgumentException("Unsupported slot")
        }

        internal fun blobTmpFilenameForSlot(slot: String): String = when (slot) {
            SLOT_PERSONAL -> KeystoreVaultBridge.BIOMETRIC_PIN_TMP_FILENAME_PERSONAL
            SLOT_SHOP -> KeystoreVaultBridge.BIOMETRIC_PIN_TMP_FILENAME_SHOP
            else -> throw IllegalArgumentException("Unsupported slot")
        }

        internal fun aadBytesForSlot(slot: String): ByteArray =
            "org.kijiji.community:biopin:$slot:v1".toByteArray(Charsets.UTF_8)

        internal fun isValidPinBytes(pinBytes: ByteArray): Boolean {
            if (pinBytes.size !in MIN_PIN_LEN..MAX_PIN_LEN) return false
            for (b in pinBytes) {
                if (b < '0'.code.toByte() || b > '9'.code.toByte()) {
                    return false
                }
            }
            return true
        }
    }

    private class BiometricStorageException : Exception()

    private val activityRef: WeakReference<FragmentActivity> = WeakReference(activity)
    private val appContext: Context = activity.applicationContext ?: activity
    private val mainHandler: Handler = Handler(Looper.getMainLooper())
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "kijiji-biometric-io").apply { isDaemon = true }
    }

    private val promptLock = Any()
    private var activePromptInFlight: Boolean = false
    private var activePrompt: BiometricPrompt? = null
    private var activePendingPin: ByteArray? = null
    private var channel: MethodChannel? = null

    fun register(messenger: BinaryMessenger) {
        val methodChannel = MethodChannel(messenger, CHANNEL_NAME)
        methodChannel.setMethodCallHandler(this)
        channel = methodChannel
    }

    fun dispose() {
        channel?.setMethodCallHandler(null)
        channel = null
        synchronized(promptLock) {
            activePendingPin?.fill(0)
            activePendingPin = null
            runCatching { activePrompt?.cancelAuthentication() }
            activePrompt = null
            activePromptInFlight = false
        }
        ioExecutor.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_IS_BIOMETRIC_AVAILABLE -> {
                result.success(isStrongBiometricAvailable())
            }
            METHOD_HAS_ENROLLED_BIOMETRIC_PIN -> {
                val slot = normalizeSlot(call.arguments)
                if (slot == null) {
                    result.error(ERROR_INVALID_ARGUMENT, "Valid slot ('personal' or 'shop') is required.", null)
                    return
                }
                try {
                    ioExecutor.execute {
                        val enrolled = runCatching { hasEnrolledBiometricPinInternal(slot) }.getOrDefault(false)
                        mainHandler.post { result.success(enrolled) }
                    }
                } catch (_: RejectedExecutionException) {
                    result.success(false)
                }
            }
            METHOD_ENROLL_BIOMETRIC_PIN -> handleEnrollBiometricPin(call, result)
            METHOD_UNLOCK_BIOMETRIC_PIN -> handleUnlockBiometricPin(call, result)
            METHOD_WIPE_BIOMETRIC_PIN -> {
                val slot = normalizeSlot(call.arguments)
                if (slot == null) {
                    result.error(ERROR_INVALID_ARGUMENT, "Valid slot ('personal' or 'shop') is required.", null)
                    return
                }
                try {
                    ioExecutor.execute {
                        val wiped = runCatching { wipeBiometricPinInternal(slot) }.getOrDefault(false)
                        mainHandler.post { result.success(wiped) }
                    }
                } catch (_: RejectedExecutionException) {
                    result.success(false)
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun isStrongBiometricAvailable(): Boolean {
        return runCatching {
            val manager = BiometricManager.from(appContext)
            manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
        }.getOrDefault(false)
    }

    private fun handleEnrollBiometricPin(call: MethodCall, result: MethodChannel.Result) {
        val args = call.arguments as? Map<*, *>
        val rawPinArg = args?.get("pinBytes") as? ByteArray
        val slot = normalizeSlot(args)
        if (slot == null || rawPinArg == null) {
            rawPinArg?.fill(0)
            result.error(ERROR_INVALID_ARGUMENT, "Valid slot and pinBytes are required.", null)
            return
        }

        // Copy into owned zeroizable buffer and immediately clear caller's codec buffer.
        val ownedPin = rawPinArg.copyOf()
        rawPinArg.fill(0)

        if (!isValidPinBytes(ownedPin)) {
            ownedPin.fill(0)
            result.error(ERROR_INVALID_ARGUMENT, "PIN must be 4..12 ASCII digits.", null)
            return
        }

        val title = sanitizePromptText(args["title"] as? String, "Enable Biometric Unlock")
        val subtitle = sanitizePromptText(args["subtitle"] as? String, "Confirm your biometric to protect your Spend PIN")
        val negativeText = sanitizePromptText(args["negativeButtonText"] as? String, "Cancel")

        if (!isStrongBiometricAvailable()) {
            ownedPin.fill(0)
            result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Strong hardware biometrics are not available.", null)
            return
        }

        val activity = activityRef.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            ownedPin.fill(0)
            result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Activity unavailable for biometric enrollment.", null)
            return
        }

        synchronized(promptLock) {
            if (activePromptInFlight) {
                ownedPin.fill(0)
                result.error(ERROR_BIOMETRIC_BUSY, "A biometric prompt is already active.", null)
                return
            }
            activePromptInFlight = true
            activePendingPin = ownedPin
        }

        try {
            ioExecutor.execute {
                val cipher: Cipher = try {
                    // CR-SJ-B3(a): Atomically zero-overwrite & delete any pre-existing blob BEFORE
                    // rotating the Keystore alias so canceling BiometricPrompt can NEVER leave an
                    // undecryptable stale envelope behind with hasEnrolledBiometricPin(slot) == true.
                    wipeBiometricPinInternal(slot)
                    val secretKey = generateFreshHardwareBiometricKey(slot)
                    initEncryptCipherWithTeeFallback(slot, secretKey)
                } catch (e: HardwareUnavailableException) {
                    releasePromptState(wipePin = true)
                    mainHandler.post {
                        result.error(
                            ERROR_BIOMETRIC_HARDWARE_UNAVAILABLE,
                            "Hardware-backed Keystore is required for biometric Spend PIN storage.",
                            null,
                        )
                    }
                    return@execute
                } catch (_: Throwable) {
                    releasePromptState(wipePin = true)
                    mainHandler.post {
                        result.error(
                            ERROR_BIOMETRIC_FAILED,
                            "Failed initializing hardware biometric cipher.",
                            null,
                        )
                    }
                    return@execute
                }

                val posted = mainHandler.post {
                    val currentActivity = activityRef.get()
                    if (currentActivity == null || currentActivity.isFinishing || currentActivity.isDestroyed) {
                        releasePromptState(wipePin = true)
                        cleanupUnusedEnrollmentKeyAsync(slot)
                        result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Activity unavailable for biometric prompt.", null)
                        return@post
                    }

                    val callback = object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                            val pinToEncrypt: ByteArray? = synchronized(promptLock) {
                                val p = activePendingPin
                                activePendingPin = null
                                activePrompt = null
                                activePromptInFlight = false
                                p
                            }
                            if (pinToEncrypt == null) {
                                cleanupUnusedEnrollmentKeyAsync(slot)
                                result.error(ERROR_BIOMETRIC_FAILED, "Biometric enrollment state expired.", null)
                                return
                            }
                            val authedCipher = authResult.cryptoObject?.cipher
                            if (authedCipher == null) {
                                pinToEncrypt.fill(0)
                                cleanupUnusedEnrollmentKeyAsync(slot)
                                result.error(ERROR_BIOMETRIC_FAILED, "Biometric hardware cipher missing.", null)
                                return
                            }

                            val aad = aadBytesForSlot(slot)
                            var iv: ByteArray? = null
                            var ciphertextAndTag: ByteArray? = null
                            val blob: ByteArray = try {
                                val generatedIv = authedCipher.iv
                                iv = generatedIv
                                if (generatedIv == null || generatedIv.size != GCM_IV_LEN_BYTES) {
                                    throw BiometricStorageException()
                                }
                                authedCipher.updateAAD(aad)
                                val encrypted = authedCipher.doFinal(pinToEncrypt)
                                ciphertextAndTag = encrypted
                                if (encrypted == null || encrypted.size != pinToEncrypt.size + GCM_TAG_LEN_BYTES) {
                                    throw BiometricStorageException()
                                }
                                val packed = ByteArray(1 + GCM_IV_LEN_BYTES + encrypted.size)
                                packed[0] = BLOB_VERSION_V1
                                System.arraycopy(generatedIv, 0, packed, 1, GCM_IV_LEN_BYTES)
                                System.arraycopy(encrypted, 0, packed, 1 + GCM_IV_LEN_BYTES, encrypted.size)
                                packed
                            } catch (_: Throwable) {
                                cleanupUnusedEnrollmentKeyAsync(slot)
                                result.error(ERROR_BIOMETRIC_FAILED, "Biometric PIN encryption failed.", null)
                                return
                            } finally {
                                pinToEncrypt.fill(0)
                                aad.fill(0)
                                iv?.fill(0)
                                ciphertextAndTag?.fill(0)
                            }

                            // CR-SJ-B3(b): Guard against executor shutdown race during dispose() and
                            // unconditionally zeroize `blob` in both normal & rejected paths.
                            try {
                                ioExecutor.execute {
                                    try {
                                        writeBiometricBlobAtomically(slot, blob)
                                        mainHandler.post { result.success(true) }
                                    } catch (_: Throwable) {
                                        runCatching { wipeBiometricPinInternal(slot) }
                                        mainHandler.post {
                                            result.error(
                                                ERROR_BIOMETRIC_FAILED,
                                                "Failed persisting biometric PIN envelope.",
                                                null,
                                            )
                                        }
                                    } finally {
                                        blob.fill(0)
                                    }
                                }
                            } catch (_: RejectedExecutionException) {
                                blob.fill(0)
                                runCatching { wipeBiometricPinInternal(slot) }
                                result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Biometric bridge disposed.", null)
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            releasePromptState(wipePin = true)
                            cleanupUnusedEnrollmentKeyAsync(slot)
                            result.error(
                                mapBiometricErrorCode(errorCode),
                                mapBiometricErrorMessage(errorCode),
                                null,
                            )
                        }

                        override fun onAuthenticationFailed() {
                            // Single failed touch while BiometricPrompt remains open; do NOT clear pending PIN.
                        }
                    }

                    try {
                        val prompt = BiometricPrompt(
                            currentActivity,
                            ContextCompat.getMainExecutor(currentActivity),
                            callback,
                        )
                        val promptInfo = BiometricPrompt.PromptInfo.Builder()
                            .setTitle(title)
                            .setSubtitle(subtitle)
                            .setNegativeButtonText(negativeText)
                            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                            .setConfirmationRequired(true)
                            .build()
                        synchronized(promptLock) {
                            activePrompt = prompt
                        }
                        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
                    } catch (_: Throwable) {
                        releasePromptState(wipePin = true)
                        cleanupUnusedEnrollmentKeyAsync(slot)
                        result.error(ERROR_BIOMETRIC_FAILED, "Failed launching biometric prompt.", null)
                    }
                }
                if (!posted) {
                    releasePromptState(wipePin = true)
                    runCatching { wipeBiometricPinInternal(slot) }
                }
            }
        } catch (_: RejectedExecutionException) {
            releasePromptState(wipePin = true)
            result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Biometric bridge disposed.", null)
        }
    }

    private fun handleUnlockBiometricPin(call: MethodCall, result: MethodChannel.Result) {
        val args = call.arguments as? Map<*, *>
        val slot = normalizeSlot(args ?: call.arguments)
        if (slot == null) {
            result.error(ERROR_INVALID_ARGUMENT, "Valid slot ('personal' or 'shop') is required.", null)
            return
        }

        val title = sanitizePromptText(args?.get("title") as? String, "Confirm with Biometrics")
        val subtitle = sanitizePromptText(args?.get("subtitle") as? String, "Unlock your Spend PIN")
        val negativeText = sanitizePromptText(args?.get("negativeButtonText") as? String, "Use PIN")

        if (!isStrongBiometricAvailable()) {
            result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Strong hardware biometrics are not available.", null)
            return
        }

        val activity = activityRef.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Activity unavailable for biometric unlock.", null)
            return
        }

        synchronized(promptLock) {
            if (activePromptInFlight) {
                result.error(ERROR_BIOMETRIC_BUSY, "A biometric prompt is already active.", null)
                return
            }
            activePromptInFlight = true
        }

        try {
            ioExecutor.execute {
                val loadedBlob = try {
                    readBiometricBlob(slot)
            } catch (_: Throwable) {
                releasePromptState(wipePin = false)
                mainHandler.post {
                    result.error(ERROR_BIOMETRIC_NOT_ENROLLED, "Biometric unlock is not enrolled for this slot.", null)
                }
                return@execute
            }

            if (loadedBlob.size !in MIN_BLOB_LEN..MAX_BLOB_LEN || loadedBlob[0] != BLOB_VERSION_V1) {
                loadedBlob.fill(0)
                runCatching { wipeBiometricPinInternal(slot) }
                releasePromptState(wipePin = false)
                mainHandler.post {
                    result.error(ERROR_BIOMETRIC_NOT_ENROLLED, "Stored biometric envelope is invalid.", null)
                }
                return@execute
            }

            val iv = loadedBlob.copyOfRange(1, 1 + GCM_IV_LEN_BYTES)
            val ciphertextAndTag = loadedBlob.copyOfRange(1 + GCM_IV_LEN_BYTES, loadedBlob.size)
            loadedBlob.fill(0)

            val cipher: Cipher = try {
                val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
                val alias = keyAliasForSlot(slot)
                if (!keyStore.containsAlias(alias)) {
                    throw NotEnrolledException()
                }
                val secretKey = (keyStore.getKey(alias, null) as? SecretKey)
                    ?: throw NotEnrolledException()
                if (!isKeyInsideSecureHardware(secretKey)) {
                    runCatching { wipeBiometricPinInternal(slot) }
                    throw HardwareUnavailableException()
                }
                Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_LEN_BITS, iv))
                }
            } catch (_: KeyPermanentlyInvalidatedException) {
                iv.fill(0)
                ciphertextAndTag.fill(0)
                runCatching { wipeBiometricPinInternal(slot) }
                releasePromptState(wipePin = false)
                mainHandler.post {
                    result.error(
                        ERROR_BIOMETRIC_INVALIDATED,
                        "Biometrics changed on this device. Please re-enable biometric unlock with your PIN.",
                        null,
                    )
                }
                return@execute
            } catch (_: NotEnrolledException) {
                iv.fill(0)
                ciphertextAndTag.fill(0)
                runCatching { wipeBiometricPinInternal(slot) }
                releasePromptState(wipePin = false)
                mainHandler.post {
                    result.error(ERROR_BIOMETRIC_NOT_ENROLLED, "Biometric unlock is not enrolled for this slot.", null)
                }
                return@execute
            } catch (_: HardwareUnavailableException) {
                iv.fill(0)
                ciphertextAndTag.fill(0)
                releasePromptState(wipePin = false)
                mainHandler.post {
                    result.error(
                        ERROR_BIOMETRIC_HARDWARE_UNAVAILABLE,
                        "Hardware-backed Keystore is required for biometric Spend PIN storage.",
                        null,
                    )
                }
                return@execute
            } catch (_: Throwable) {
                iv.fill(0)
                ciphertextAndTag.fill(0)
                releasePromptState(wipePin = false)
                mainHandler.post {
                    result.error(ERROR_BIOMETRIC_FAILED, "Failed preparing biometric hardware decrypt cipher.", null)
                }
                return@execute
            } finally {
                iv.fill(0)
            }

            val posted = mainHandler.post {
                val currentActivity = activityRef.get()
                if (currentActivity == null || currentActivity.isFinishing || currentActivity.isDestroyed) {
                    ciphertextAndTag.fill(0)
                    releasePromptState(wipePin = false)
                    result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Activity unavailable for biometric prompt.", null)
                    return@post
                }

                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                        releasePromptState(wipePin = false)
                        val authedCipher = authResult.cryptoObject?.cipher
                        if (authedCipher == null) {
                            ciphertextAndTag.fill(0)
                            result.error(ERROR_BIOMETRIC_FAILED, "Biometric hardware cipher missing.", null)
                            return
                        }
                        val aad = aadBytesForSlot(slot)
                        var plaintextPin: ByteArray? = null
                        var successInvoked = false
                        try {
                            authedCipher.updateAAD(aad)
                            val decrypted = authedCipher.doFinal(ciphertextAndTag)
                            plaintextPin = decrypted
                            if (decrypted == null || !isValidPinBytes(decrypted)) {
                                throw BiometricStorageException()
                            }
                            // MethodChannel serializes ByteArray synchronously inside result.success().
                            successInvoked = true
                            result.success(decrypted)
                        } catch (_: AEADBadTagException) {
                            // CR-SJ-B3(a): Self-heal tampered/corrupted/mismatched envelope.
                            selfHealInvalidBiometricEnvelope(slot, result, successInvoked)
                        } catch (_: BadPaddingException) {
                            selfHealInvalidBiometricEnvelope(slot, result, successInvoked)
                        } catch (_: KeyPermanentlyInvalidatedException) {
                            selfHealInvalidBiometricEnvelope(slot, result, successInvoked)
                        } catch (_: Throwable) {
                            if (!successInvoked) {
                                result.error(ERROR_BIOMETRIC_FAILED, "Failed unwrapping biometric PIN.", null)
                            }
                        } finally {
                            plaintextPin?.fill(0)
                            ciphertextAndTag.fill(0)
                            aad.fill(0)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        ciphertextAndTag.fill(0)
                        releasePromptState(wipePin = false)
                        result.error(
                            mapBiometricErrorCode(errorCode),
                            mapBiometricErrorMessage(errorCode),
                            null,
                        )
                    }

                    override fun onAuthenticationFailed() {
                        // Single failed touch while BiometricPrompt stays open; keep ciphertext intact for retry.
                    }
                }

                try {
                    val prompt = BiometricPrompt(
                        currentActivity,
                        ContextCompat.getMainExecutor(currentActivity),
                        callback,
                    )
                    val promptInfo = BiometricPrompt.PromptInfo.Builder()
                        .setTitle(title)
                        .setSubtitle(subtitle)
                        .setNegativeButtonText(negativeText)
                        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                        .setConfirmationRequired(true)
                        .build()
                    synchronized(promptLock) {
                        activePrompt = prompt
                    }
                    prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
                } catch (_: Throwable) {
                    ciphertextAndTag.fill(0)
                    releasePromptState(wipePin = false)
                    result.error(ERROR_BIOMETRIC_FAILED, "Failed launching biometric prompt.", null)
                }
            }
            if (!posted) {
                ciphertextAndTag.fill(0)
                releasePromptState(wipePin = false)
            }
            }
        } catch (_: RejectedExecutionException) {
            releasePromptState(wipePin = false)
            result.error(ERROR_BIOMETRIC_UNAVAILABLE, "Biometric bridge disposed.", null)
        }
    }

    private fun cleanupUnusedEnrollmentKeyAsync(slot: String) {
        try {
            ioExecutor.execute {
                runCatching { wipeBiometricPinInternal(slot) }
            }
        } catch (_: RejectedExecutionException) {
            runCatching { wipeBiometricPinInternal(slot) }
        }
    }

    private fun selfHealInvalidBiometricEnvelope(
        slot: String,
        result: MethodChannel.Result,
        successInvoked: Boolean,
    ) {
        if (successInvoked) return
        val msg = "Biometrics changed or stored credential was invalidated. Please re-enable biometric unlock with your PIN."
        try {
            ioExecutor.execute {
                runCatching { wipeBiometricPinInternal(slot) }
                mainHandler.post {
                    result.error(ERROR_BIOMETRIC_INVALIDATED, msg, null)
                }
            }
        } catch (_: RejectedExecutionException) {
            runCatching { wipeBiometricPinInternal(slot) }
            result.error(ERROR_BIOMETRIC_INVALIDATED, msg, null)
        }
    }

    private fun releasePromptState(wipePin: Boolean) {
        synchronized(promptLock) {
            if (wipePin) {
                activePendingPin?.fill(0)
                activePendingPin = null
            }
            activePrompt = null
            activePromptInFlight = false
        }
    }

    private class HardwareUnavailableException : Exception()
    private class NotEnrolledException : Exception()

    private fun generateFreshHardwareBiometricKey(slot: String): SecretKey {
        val alias = keyAliasForSlot(slot)
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val sbKey = StrongBoxBiometricHelper.tryGenerateStrongBoxBiometricKey(appContext, alias)
            if (sbKey != null && isKeyInsideSecureHardware(sbKey)) {
                return sbKey
            }
            runCatching {
                if (keyStore.containsAlias(alias)) {
                    keyStore.deleteEntry(alias)
                }
            }
        }
        val teeKey = generateTeeBiometricKey(alias)
        if (!isKeyInsideSecureHardware(teeKey)) {
            runCatching { keyStore.deleteEntry(alias) }
            throw HardwareUnavailableException()
        }
        return teeKey
    }

    private fun initEncryptCipherWithTeeFallback(slot: String, initialKey: SecretKey): Cipher {
        return try {
            Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, initialKey)
            }
        } catch (e: Throwable) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P ||
                !StrongBoxBiometricHelper.hasStrongBoxFeature(appContext)
            ) {
                throw e
            }
            val alias = keyAliasForSlot(slot)
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            runCatching { keyStore.deleteEntry(alias) }
            val teeKey = generateTeeBiometricKey(alias)
            if (!isKeyInsideSecureHardware(teeKey)) {
                runCatching { keyStore.deleteEntry(alias) }
                throw HardwareUnavailableException()
            }
            Cipher.getInstance(CIPHER_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, teeKey)
            }
        }
    }

    private fun generateTeeBiometricKey(alias: String): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE_PROVIDER,
        )
        keyGenerator.init(buildBiometricKeyGenSpecBuilder(alias).build())
        return keyGenerator.generateKey() ?: throw BiometricStorageException()
    }

    private fun buildBiometricKeyGenSpecBuilder(alias: String): KeyGenParameterSpec.Builder {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        return builder
    }

    @TargetApi(Build.VERSION_CODES.P)
    private object StrongBoxBiometricHelper {
        fun hasStrongBoxFeature(context: Context): Boolean {
            return runCatching {
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            }.getOrDefault(false)
        }

        fun tryGenerateStrongBoxBiometricKey(context: Context, alias: String): SecretKey? {
            if (!hasStrongBoxFeature(context)) return null
            return try {
                val keyGenerator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES,
                    KEYSTORE_PROVIDER,
                )
                val builder = KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(KEY_SIZE_BITS)
                    .setRandomizedEncryptionRequired(true)
                    .setUserAuthenticationRequired(true)
                    .setInvalidatedByBiometricEnrollment(true)
                    .setIsStrongBoxBacked(true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(-1)
                }
                keyGenerator.init(builder.build())
                keyGenerator.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                null
            } catch (_: ProviderException) {
                null
            } catch (_: GeneralSecurityException) {
                null
            } catch (_: IllegalStateException) {
                null
            } catch (_: UnsupportedOperationException) {
                null
            }
        }
    }

    /**
     * Strictly verifies hardware Keystore backing (`SEC-SJ-01`):
     * - API 31+ (`S`+): requires `SECURITY_LEVEL_TRUSTED_ENVIRONMENT` or `SECURITY_LEVEL_STRONGBOX`.
     * - API 24-30: requires `KeyInfo.isInsideSecureHardware == true`.
     * Software-only keystores fail closed (`false`).
     */
    private fun isKeyInsideSecureHardware(secretKey: SecretKey): Boolean {
        return try {
            val factory = SecretKeyFactory.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                KEYSTORE_PROVIDER,
            )
            val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as? KeyInfo
                ?: return false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                    keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            } else {
                @Suppress("DEPRECATION")
                keyInfo.isInsideSecureHardware
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun hasEnrolledBiometricPinInternal(slot: String): Boolean {
        val rootDir = resolveCanonicalNoBackupDir(createIfMissing = false) ?: return false
        val blobFile = File(rootDir, blobFilenameForSlot(slot))
        assertNotSymlink(blobFile)
        if (!blobFile.exists() || !blobFile.isFile) return false
        val len = blobFile.length()
        if (len < MIN_BLOB_LEN.toLong() || len > MAX_BLOB_LEN.toLong()) return false

        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val alias = keyAliasForSlot(slot)
        if (!keyStore.containsAlias(alias)) return false
        val key = keyStore.getKey(alias, null) as? SecretKey ?: return false
        return isKeyInsideSecureHardware(key)
    }

    private fun wipeBiometricPinInternal(slot: String): Boolean {
        val rootDir = resolveCanonicalNoBackupDir(createIfMissing = false)
        if (rootDir != null) {
            val blobFile = File(rootDir, blobFilenameForSlot(slot))
            val tmpFile = File(rootDir, blobTmpFilenameForSlot(slot))
            secureZeroAndDeleteFile(blobFile)
            secureZeroAndDeleteFile(tmpFile)
            fsyncDirectoryBestEffort(rootDir)
        }
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val alias = keyAliasForSlot(slot)
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
        return true
    }

    private fun resolveCanonicalNoBackupDir(createIfMissing: Boolean): File? {
        val noBackupDir = appContext.noBackupFilesDir ?: throw BiometricStorageException()
        assertNotSymlink(noBackupDir)
        if (!noBackupDir.exists()) {
            if (!createIfMissing) return null
            if (!noBackupDir.mkdirs()) throw BiometricStorageException()
        }
        if (!noBackupDir.isDirectory) throw BiometricStorageException()
        val canonical = noBackupDir.canonicalFile
        assertNotSymlink(canonical)
        if (!canonical.exists() || !canonical.isDirectory) throw BiometricStorageException()
        return canonical
    }

    private fun readBiometricBlob(slot: String): ByteArray {
        val rootDir = resolveCanonicalNoBackupDir(createIfMissing = false)
            ?: throw NotEnrolledException()
        val blobFile = File(rootDir, blobFilenameForSlot(slot))
        assertNotSymlink(blobFile)
        assertRegularFileIfExists(blobFile)
        if (!blobFile.exists()) throw NotEnrolledException()

        val len = blobFile.length()
        if (len < MIN_BLOB_LEN.toLong() || len > MAX_BLOB_LEN.toLong()) {
            throw BiometricStorageException()
        }
        val expected = len.toInt()
        val buf = ByteArray(expected)
        try {
            FileInputStream(blobFile).use { fis ->
                var offset = 0
                while (offset < expected) {
                    val read = fis.read(buf, offset, expected - offset)
                    if (read <= 0) throw BiometricStorageException()
                    offset += read
                }
                if (fis.read() != -1) throw BiometricStorageException()
            }
            return buf
        } catch (e: Throwable) {
            buf.fill(0)
            throw e
        }
    }

    private fun writeBiometricBlobAtomically(slot: String, blob: ByteArray) {
        if (blob.size !in MIN_BLOB_LEN..MAX_BLOB_LEN) {
            throw BiometricStorageException()
        }
        val rootDir = resolveCanonicalNoBackupDir(createIfMissing = true)
            ?: throw BiometricStorageException()
        val tmpFile = File(rootDir, blobTmpFilenameForSlot(slot))
        val targetFile = File(rootDir, blobFilenameForSlot(slot))
        assertNotSymlink(tmpFile)
        assertNotSymlink(targetFile)

        if (tmpFile.exists() && !tmpFile.delete()) {
            throw BiometricStorageException()
        }

        try {
            if (!tmpFile.createNewFile()) {
                throw BiometricStorageException()
            }
            val permsApplied =
                tmpFile.setReadable(false, false) &&
                    tmpFile.setWritable(false, false) &&
                    tmpFile.setExecutable(false, false) &&
                    tmpFile.setReadable(true, true) &&
                    tmpFile.setWritable(true, true)
            if (!permsApplied) {
                throw BiometricStorageException()
            }
            Os.chmod(tmpFile.path, OsConstants.S_IRUSR or OsConstants.S_IWUSR)
            assertNotSymlink(tmpFile)
            FileOutputStream(tmpFile, false).use { fos ->
                fos.write(blob)
                fos.flush()
                fos.fd.sync()
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Files.move(
                    tmpFile.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } else {
                Os.rename(tmpFile.path, targetFile.path)
            }
            fsyncDirectoryBestEffort(rootDir)
        } catch (e: Throwable) {
            runCatching { tmpFile.delete() }
            throw e
        }
    }

    private fun secureZeroAndDeleteFile(file: File) {
        assertNotSymlink(file)
        assertRegularFileIfExists(file)
        if (!file.exists()) return
        val fileLen = file.length()
        if (fileLen > 0L) {
            val zeros = ByteArray(minOf(fileLen, 4096L).toInt())
            RandomAccessFile(file, "rw").use { raf ->
                raf.seek(0L)
                var remaining = fileLen
                while (remaining > 0L) {
                    val toWrite = minOf(remaining, zeros.size.toLong()).toInt()
                    raf.write(zeros, 0, toWrite)
                    remaining -= toWrite.toLong()
                }
                raf.fd.sync()
            }
        }
        assertNotSymlink(file)
        if (!file.delete() && file.exists()) {
            throw BiometricStorageException()
        }
    }

    private fun assertNotSymlink(file: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (Files.isSymbolicLink(file.toPath())) {
                throw BiometricStorageException()
            }
        }
        try {
            val stat = Os.lstat(file.path)
            if (OsConstants.S_ISLNK(stat.st_mode)) {
                throw BiometricStorageException()
            }
        } catch (e: ErrnoException) {
            if (e.errno != OsConstants.ENOENT) {
                throw BiometricStorageException()
            }
        }
        if (file.exists()) {
            val parent = file.parentFile
            if (parent != null) {
                val expectedCanon = File(parent.canonicalFile, file.name).path
                if (file.canonicalPath != expectedCanon) {
                    throw BiometricStorageException()
                }
            }
        }
    }

    private fun assertRegularFileIfExists(file: File) {
        if (file.exists() && !file.isFile) {
            throw BiometricStorageException()
        }
    }

    private fun fsyncDirectoryBestEffort(dir: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { ch -> ch.force(true) }
            } catch (_: Exception) {
                // Best-effort directory fsync.
            }
        } else {
            var dirFd: FileDescriptor? = null
            try {
                dirFd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
                Os.fsync(dirFd)
            } catch (_: Exception) {
                // Best-effort directory fsync on API 24-25.
            } finally {
                if (dirFd != null) {
                    runCatching { Os.close(dirFd) }
                }
            }
        }
    }

    private fun sanitizePromptText(raw: String?, fallback: String): String {
        if (raw.isNullOrBlank()) return fallback
        val clean = raw.trim().filter { ch ->
            val code = ch.code
            code >= 0x20 && code != 0x7F && code !in 0x202A..0x202E && code !in 0x2066..0x2069
        }
        if (clean.isEmpty()) return fallback
        return if (clean.length > MAX_PROMPT_TEXT_LEN) clean.substring(0, MAX_PROMPT_TEXT_LEN) else clean
    }

    private fun mapBiometricErrorCode(errorCode: Int): String = when (errorCode) {
        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_USER_CANCELED,
        BiometricPrompt.ERROR_CANCELED,
        -> ERROR_BIOMETRIC_CANCELED
        BiometricPrompt.ERROR_LOCKOUT,
        BiometricPrompt.ERROR_LOCKOUT_PERMANENT,
        -> ERROR_BIOMETRIC_LOCKED_OUT
        BiometricPrompt.ERROR_NO_BIOMETRICS,
        BiometricPrompt.ERROR_HW_NOT_PRESENT,
        BiometricPrompt.ERROR_HW_UNAVAILABLE,
        -> ERROR_BIOMETRIC_UNAVAILABLE
        else -> ERROR_BIOMETRIC_FAILED
    }

    private fun mapBiometricErrorMessage(errorCode: Int): String = when (errorCode) {
        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_USER_CANCELED,
        BiometricPrompt.ERROR_CANCELED,
        -> "Biometric prompt canceled."
        BiometricPrompt.ERROR_LOCKOUT,
        BiometricPrompt.ERROR_LOCKOUT_PERMANENT,
        -> "Biometric authentication temporarily locked. Use your Spend PIN."
        BiometricPrompt.ERROR_NO_BIOMETRICS,
        BiometricPrompt.ERROR_HW_NOT_PRESENT,
        BiometricPrompt.ERROR_HW_UNAVAILABLE,
        -> "Strong hardware biometrics are not available."
        else -> "Biometric authentication failed. Use your Spend PIN."
    }
}
