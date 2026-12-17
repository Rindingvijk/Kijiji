package org.kijiji.community.security

import android.annotation.TargetApi
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.security.SecureRandom
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Tier-1 Android hardware-backed Keystore / StrongBox key-wrapping bridge for Slice M2.1
 * (`ARCH-M2S1-001` §2, `SEC-M21-01`).
 *
 * Wraps a 32-byte random Master Storage Key (MSK) under an AndroidKeyStore AES-256-GCM key
 * (StrongBox preferred on API 28+ with transparent hardware TEE fallback; zero plaintext fallback)
 * and persists the 61-byte authenticated envelope `[0x01 | iv(12) | ct+tag(48)]` atomically inside
 * `Context.noBackupFilesDir`.
 */
object KeystoreVaultBridge {
    const val CHANNEL_NAME: String = "org.kijiji.community/key_custody"
    const val METHOD_GET_OR_CREATE_STORAGE_BOOTSTRAP: String = "getOrCreateStorageBootstrap"
    const val KEY_ALIAS: String = "org.kijiji.community.storage_wrap_key.v1"
    const val ERROR_CODE_KEYSTORE_UNAVAILABLE: String = "KEYSTORE_UNAVAILABLE"

    private const val ERROR_MSG_KEYSTORE_UNAVAILABLE: String = "Hardware key storage unavailable"
    private const val KEYSTORE_PROVIDER: String = "AndroidKeyStore"
    private const val CIPHER_TRANSFORMATION: String = "AES/GCM/NoPadding"
    private const val AAD_CONTEXT: String = "org.kijiji.community:msk:v1"

    private const val VAULT_DB_FILENAME: String = "kijiji_vault.db"
    private const val VAULT_WAL_FILENAME: String = "kijiji_vault.db-wal"
    private const val VAULT_SHM_FILENAME: String = "kijiji_vault.db-shm"
    private const val VAULT_JOURNAL_FILENAME: String = "kijiji_vault.db-journal"
    private const val WRAPPED_MSK_FILENAME: String = "kijiji_msk.bin"
    private const val WRAPPED_MSK_TMP_FILENAME: String = "kijiji_msk.bin.tmp"

    private const val BLOB_VERSION_V1: Byte = 0x01
    private const val GCM_IV_LEN_BYTES: Int = 12
    private const val GCM_TAG_LEN_BITS: Int = 128
    private const val MSK_LEN_BYTES: Int = 32
    private const val CIPHERTEXT_AND_TAG_LEN_BYTES: Int = 48
    private const val WRAPPED_BLOB_LEN_BYTES: Int = 61
    private const val KEY_SIZE_BITS: Int = 256

    class StorageBootstrapResult(
        val storageRootDir: String,
        val dbPath: String,
        val masterStorageKeyBytes: ByteArray,
        val strongBoxBacked: Boolean,
    ) {
        override fun toString(): String = "StorageBootstrapResult(<REDACTED>)"
    }

    private class KeystoreUnavailableException : Exception()

    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }
    private val ioExecutor: ExecutorService by lazy {
        Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "kijiji-keystore-io").apply {
                isDaemon = true
            }
        }
    }

    fun register(messenger: BinaryMessenger, context: Context) {
        val appContext = context.applicationContext ?: context
        MethodChannel(messenger, CHANNEL_NAME).setMethodCallHandler { call, result ->
            when (call.method) {
                METHOD_GET_OR_CREATE_STORAGE_BOOTSTRAP -> {
                    try {
                        ioExecutor.execute {
                            var bootstrap: StorageBootstrapResult? = null
                            try {
                                val current = getOrCreateStorageBootstrap(appContext)
                                bootstrap = current
                                val posted = mainHandler.post {
                                    var successInvoked = false
                                    try {
                                        val payload = mapOf<String, Any>(
                                            "storageRootDir" to current.storageRootDir,
                                            "dbPath" to current.dbPath,
                                            "masterStorageKeyBytes" to current.masterStorageKeyBytes,
                                            "strongBoxBacked" to current.strongBoxBacked,
                                        )
                                        // MethodChannel serializes ByteArray synchronously inside result.success().
                                        successInvoked = true
                                        result.success(payload)
                                    } catch (_: Throwable) {
                                        if (!successInvoked) {
                                            result.error(
                                                ERROR_CODE_KEYSTORE_UNAVAILABLE,
                                                ERROR_MSG_KEYSTORE_UNAVAILABLE,
                                                null,
                                            )
                                        }
                                    } finally {
                                        current.masterStorageKeyBytes.fill(0)
                                    }
                                }
                                if (!posted) {
                                    current.masterStorageKeyBytes.fill(0)
                                }
                            } catch (_: Throwable) {
                                bootstrap?.masterStorageKeyBytes?.fill(0)
                                mainHandler.post {
                                    result.error(
                                        ERROR_CODE_KEYSTORE_UNAVAILABLE,
                                        ERROR_MSG_KEYSTORE_UNAVAILABLE,
                                        null,
                                    )
                                }
                            }
                        }
                    } catch (_: Throwable) {
                        result.error(
                            ERROR_CODE_KEYSTORE_UNAVAILABLE,
                            ERROR_MSG_KEYSTORE_UNAVAILABLE,
                            null,
                        )
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    @Synchronized
    fun getOrCreateStorageBootstrap(context: Context): StorageBootstrapResult {
        val noBackupDir = context.noBackupFilesDir ?: throw KeystoreUnavailableException()
        assertNotSymlink(noBackupDir)
        if (!noBackupDir.exists() && !noBackupDir.mkdirs()) {
            throw KeystoreUnavailableException()
        }
        if (!noBackupDir.isDirectory) {
            throw KeystoreUnavailableException()
        }

        val canonicalRootDir = noBackupDir.canonicalFile
        assertNotSymlink(canonicalRootDir)
        if (!canonicalRootDir.exists() || !canonicalRootDir.isDirectory) {
            throw KeystoreUnavailableException()
        }

        val mskFile = File(canonicalRootDir, WRAPPED_MSK_FILENAME)
        val mskTmpFile = File(canonicalRootDir, WRAPPED_MSK_TMP_FILENAME)
        val vaultDbFile = File(canonicalRootDir, VAULT_DB_FILENAME)
        val vaultWalFile = File(canonicalRootDir, VAULT_WAL_FILENAME)
        val vaultShmFile = File(canonicalRootDir, VAULT_SHM_FILENAME)
        val vaultJournalFile = File(canonicalRootDir, VAULT_JOURNAL_FILENAME)

        assertNotSymlink(mskFile)
        assertNotSymlink(mskTmpFile)
        assertNotSymlink(vaultDbFile)
        assertNotSymlink(vaultWalFile)
        assertNotSymlink(vaultShmFile)
        assertNotSymlink(vaultJournalFile)

        assertRegularFileIfExists(mskFile)
        assertRegularFileIfExists(mskTmpFile)
        assertRegularFileIfExists(vaultDbFile)
        assertRegularFileIfExists(vaultWalFile)
        assertRegularFileIfExists(vaultShmFile)
        assertRegularFileIfExists(vaultJournalFile)

        val mskExists = mskFile.exists()
        val vaultArtifactExists =
            vaultDbFile.exists() ||
                vaultWalFile.exists() ||
                vaultShmFile.exists() ||
                vaultJournalFile.exists()

        // SEC-M21-01 Split-Brain Guard: fail closed if any vault DB/WAL artifact exists without
        // its wrapped MSK file (never regenerate a new MSK and strand/destroy an existing vault).
        if (!mskExists && vaultArtifactExists) {
            throw KeystoreUnavailableException()
        }

        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val aliasExists = keyStore.containsAlias(KEY_ALIAS)

        // SEC-M21-01 Alias-Overwrite Guard: fail closed if wrapped MSK exists without its Keystore
        // wrapping key (never call KeyGenerator.generateKey() when mskFile or vault exists).
        if (mskExists && !aliasExists) {
            throw KeystoreUnavailableException()
        }

        val rootPath = canonicalRootDir.path
        val dbPath = vaultDbFile.path

        if (mskExists) {
            val secretKey = loadExistingSecretKey(keyStore)
            val msk = unwrapMasterStorageKey(secretKey, mskFile)
            val strongBoxBacked = isKeyStrongBoxBacked(secretKey)
            return StorageBootstrapResult(
                storageRootDir = rootPath,
                dbPath = dbPath,
                masterStorageKeyBytes = msk,
                strongBoxBacked = strongBoxBacked,
            )
        }

        val (secretKey, strongBoxBacked) = if (aliasExists) {
            // Pre-existing alias with no MSK file and no vault DB/WAL: reuse alias without
            // overwriting it (safe recovery if first install crashed before atomic MSK rename).
            val existingKey = loadExistingSecretKey(keyStore)
            Pair(existingKey, isKeyStrongBoxBacked(existingKey))
        } else {
            // Only generate a fresh wrapping key when !mskExists && !vaultArtifactExists && !aliasExists.
            generateWrappingKey(context)
        }

        val msk = generateMasterStorageKey()
        try {
            val wrappedBlob = wrapMasterStorageKey(secretKey, msk)
            try {
                writeWrappedBlobAtomically(canonicalRootDir, mskTmpFile, mskFile, wrappedBlob)
            } finally {
                wrappedBlob.fill(0)
            }
            return StorageBootstrapResult(
                storageRootDir = rootPath,
                dbPath = dbPath,
                masterStorageKeyBytes = msk,
                strongBoxBacked = strongBoxBacked,
            )
        } catch (e: Throwable) {
            msk.fill(0)
            throw if (e is KeystoreUnavailableException) e else KeystoreUnavailableException()
        }
    }

    private fun loadExistingSecretKey(keyStore: KeyStore): SecretKey {
        return (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)
            ?: throw KeystoreUnavailableException()
    }

    private fun generateWrappingKey(context: Context): Pair<SecretKey, Boolean> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val strongBoxKey = StrongBoxKeyHelper.tryGenerateStrongBoxWrappingKey(context)
            if (strongBoxKey != null) {
                return Pair(strongBoxKey, true)
            }
        }
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE_PROVIDER,
        )
        keyGenerator.init(buildKeyGenParameterSpecBuilder().build())
        val teeKey: SecretKey = keyGenerator.generateKey() ?: throw KeystoreUnavailableException()
        return Pair(teeKey, isKeyStrongBoxBacked(teeKey))
    }

    private fun buildKeyGenParameterSpecBuilder(): KeyGenParameterSpec.Builder {
        return KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
    }

    @TargetApi(Build.VERSION_CODES.P)
    private object StrongBoxKeyHelper {
        fun tryGenerateStrongBoxWrappingKey(context: Context): SecretKey? {
            if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
                return null
            }
            return try {
                val keyGenerator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES,
                    KeystoreVaultBridge.KEYSTORE_PROVIDER,
                )
                val spec = KeystoreVaultBridge.buildKeyGenParameterSpecBuilder()
                    .setIsStrongBoxBacked(true)
                    .build()
                keyGenerator.init(spec)
                keyGenerator.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                null
            } catch (_: ProviderException) {
                null
            } catch (_: GeneralSecurityException) {
                null
            }
        }
    }

    private fun isKeyStrongBoxBacked(secretKey: SecretKey): Boolean {
        return try {
            val factory = SecretKeyFactory.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                KEYSTORE_PROVIDER,
            )
            val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as? KeyInfo
                ?: return false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            } else {
                false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun generateMasterStorageKey(): ByteArray {
        val msk = ByteArray(MSK_LEN_BYTES)
        SecureRandom().nextBytes(msk)
        if (isAllZero(msk)) {
            msk.fill(0)
            throw KeystoreUnavailableException()
        }
        return msk
    }

    private fun wrapMasterStorageKey(secretKey: SecretKey, msk: ByteArray): ByteArray {
        if (msk.size != MSK_LEN_BYTES || isAllZero(msk)) {
            throw KeystoreUnavailableException()
        }
        val aad = AAD_CONTEXT.toByteArray(Charsets.UTF_8)
        var iv: ByteArray? = null
        var ciphertextAndTag: ByteArray? = null
        try {
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            // ENCRYPT_MODE with NO caller-supplied IV (required by setRandomizedEncryptionRequired(true)).
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val generatedIv: ByteArray? = cipher.iv
            iv = generatedIv
            if (generatedIv == null || generatedIv.size != GCM_IV_LEN_BYTES) {
                throw KeystoreUnavailableException()
            }
            cipher.updateAAD(aad)
            val encrypted: ByteArray? = cipher.doFinal(msk)
            ciphertextAndTag = encrypted
            if (encrypted == null || encrypted.size != CIPHERTEXT_AND_TAG_LEN_BYTES) {
                throw KeystoreUnavailableException()
            }
            val blob = ByteArray(WRAPPED_BLOB_LEN_BYTES)
            blob[0] = BLOB_VERSION_V1
            System.arraycopy(generatedIv, 0, blob, 1, GCM_IV_LEN_BYTES)
            System.arraycopy(
                encrypted,
                0,
                blob,
                1 + GCM_IV_LEN_BYTES,
                CIPHERTEXT_AND_TAG_LEN_BYTES,
            )
            return blob
        } finally {
            aad.fill(0)
            iv?.fill(0)
            ciphertextAndTag?.fill(0)
        }
    }

    private fun unwrapMasterStorageKey(secretKey: SecretKey, mskFile: File): ByteArray {
        val blob = readExactBlob(mskFile)
        val aad = AAD_CONTEXT.toByteArray(Charsets.UTF_8)
        var iv: ByteArray? = null
        var ciphertextAndTag: ByteArray? = null
        try {
            if (blob.size != WRAPPED_BLOB_LEN_BYTES || blob[0] != BLOB_VERSION_V1) {
                throw KeystoreUnavailableException()
            }
            val parsedIv = blob.copyOfRange(1, 1 + GCM_IV_LEN_BYTES)
            iv = parsedIv
            val parsedCt = blob.copyOfRange(1 + GCM_IV_LEN_BYTES, WRAPPED_BLOB_LEN_BYTES)
            ciphertextAndTag = parsedCt

            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                secretKey,
                GCMParameterSpec(GCM_TAG_LEN_BITS, parsedIv),
            )
            cipher.updateAAD(aad)
            val msk: ByteArray = cipher.doFinal(parsedCt) ?: throw KeystoreUnavailableException()
            if (msk.size != MSK_LEN_BYTES || isAllZero(msk)) {
                msk.fill(0)
                throw KeystoreUnavailableException()
            }
            return msk
        } finally {
            blob.fill(0)
            aad.fill(0)
            iv?.fill(0)
            ciphertextAndTag?.fill(0)
        }
    }

    private fun readExactBlob(mskFile: File): ByteArray {
        if (mskFile.length() != WRAPPED_BLOB_LEN_BYTES.toLong()) {
            throw KeystoreUnavailableException()
        }
        val buf = ByteArray(WRAPPED_BLOB_LEN_BYTES)
        try {
            FileInputStream(mskFile).use { fis ->
                var offset = 0
                while (offset < WRAPPED_BLOB_LEN_BYTES) {
                    val read = fis.read(buf, offset, WRAPPED_BLOB_LEN_BYTES - offset)
                    if (read <= 0) {
                        throw KeystoreUnavailableException()
                    }
                    offset += read
                }
                if (fis.read() != -1) {
                    throw KeystoreUnavailableException()
                }
            }
            return buf
        } catch (e: Exception) {
            buf.fill(0)
            throw if (e is KeystoreUnavailableException) e else KeystoreUnavailableException()
        }
    }

    private fun writeWrappedBlobAtomically(
        rootDir: File,
        tmpFile: File,
        targetFile: File,
        blob: ByteArray,
    ) {
        if (blob.size != WRAPPED_BLOB_LEN_BYTES) {
            throw KeystoreUnavailableException()
        }
        assertNotSymlink(tmpFile)
        assertNotSymlink(targetFile)

        if (tmpFile.exists() && !tmpFile.delete()) {
            throw KeystoreUnavailableException()
        }

        try {
            if (!tmpFile.createNewFile()) {
                throw KeystoreUnavailableException()
            }
            // Enforce strict POSIX 0600 permissions BEFORE writing any bytes to the temp file.
            val permsApplied =
                tmpFile.setReadable(false, false) &&
                    tmpFile.setWritable(false, false) &&
                    tmpFile.setExecutable(false, false) &&
                    tmpFile.setReadable(true, true) &&
                    tmpFile.setWritable(true, true)
            if (!permsApplied) {
                throw KeystoreUnavailableException()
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
        } catch (e: Exception) {
            tmpFile.delete()
            throw if (e is KeystoreUnavailableException) e else KeystoreUnavailableException()
        }
    }

    private fun fsyncDirectoryBestEffort(dir: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { channel ->
                    channel.force(true)
                }
            } catch (_: Exception) {
                // Best-effort for virtual filesystems that disallow directory fsync; real ext4/f2fs syncs above.
            }
        } else {
            var dirFd: FileDescriptor? = null
            try {
                dirFd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
                Os.fsync(dirFd)
            } catch (_: Exception) {
                // Best-effort for virtual filesystems on API 24-25.
            } finally {
                if (dirFd != null) {
                    try {
                        Os.close(dirFd)
                    } catch (_: Exception) {
                        // Ignore close errors on read-only directory descriptor.
                    }
                }
            }
        }
    }

    private fun assertNotSymlink(file: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (Files.isSymbolicLink(file.toPath())) {
                throw KeystoreUnavailableException()
            }
        }
        try {
            val stat = Os.lstat(file.path)
            if (OsConstants.S_ISLNK(stat.st_mode)) {
                throw KeystoreUnavailableException()
            }
        } catch (e: ErrnoException) {
            if (e.errno != OsConstants.ENOENT) {
                throw KeystoreUnavailableException()
            }
        }
        if (file.exists()) {
            val parent = file.parentFile
            if (parent != null) {
                val expectedCanon = File(parent.canonicalFile, file.name).path
                val actualCanon = file.canonicalPath
                if (actualCanon != expectedCanon) {
                    throw KeystoreUnavailableException()
                }
            }
        }
    }

    private fun assertRegularFileIfExists(file: File) {
        if (file.exists() && !file.isFile) {
            throw KeystoreUnavailableException()
        }
    }

    private fun isAllZero(bytes: ByteArray): Boolean {
        var acc = 0
        for (b in bytes) {
            acc = acc or (b.toInt() and 0xFF)
        }
        return acc == 0
    }
}
