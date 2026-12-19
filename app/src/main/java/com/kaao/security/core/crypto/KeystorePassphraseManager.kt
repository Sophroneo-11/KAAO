package com.kaao.security.core.crypto

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Hardware-backed Android Keystore AES-256-GCM wrapper.
 * - Wraps the 32-byte random SQLCipher 4.6.1 vault key using atomic writes.
 * - Wraps user API secrets (e.g. VirusTotal).
 * - Provides streaming envelope AES-256-GCM encryption/decryption for KAAO's Secure Quarantine Vault
 *   (per-file 256-bit DEK wrapped by the Android Keystore KEK, keeping memory usage constant at 64 KiB).
 */
@Singleton
class KeystorePassphraseManager @Inject constructor(
    @ApplicationContext private val context: Context
) {
    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    private val lock = Any()
    private val secureRandom = SecureRandom()

    fun getOrCreateDatabasePassphrase(): ByteArray = synchronized(lock) {
        val wrappedFile = File(context.noBackupFilesDir, WRAPPED_DB_KEY_FILE)
        if (wrappedFile.exists()) {
            val decrypted = runCatching {
                decryptPayload(wrappedFile.readText(Charsets.UTF_8))
            }.getOrNull()
            if (decrypted != null && decrypted.size == DB_KEY_BYTES) {
                return decrypted
            }
        }
        val rawPassphrase = ByteArray(DB_KEY_BYTES).also { secureRandom.nextBytes(it) }
        val wrapped = encryptPayload(rawPassphrase)
        writeAtomically(wrappedFile, wrapped)
        rawPassphrase
    }

    fun encryptSecret(plaintext: String): String = synchronized(lock) {
        encryptPayload(plaintext.toByteArray(Charsets.UTF_8))
    }

    fun decryptSecret(encodedCiphertext: String): String? = synchronized(lock) {
        if (encodedCiphertext.isBlank()) return null
        runCatching {
            decryptPayload(encodedCiphertext).toString(Charsets.UTF_8)
        }.getOrNull()
    }

    fun isHardwareKeyReady(): Boolean = runCatching {
        getOrCreateMasterKey()
        true
    }.getOrDefault(false)

    /**
     * Encrypts [input] to [output] using AES-256-GCM envelope encryption:
     * [MAGIC(4)] [wrappedDekLen(2)] [wrappedDekBytes] [fileIvLen(1)] [fileIvBytes] [AES-GCM ciphertext+tag]
     */
    fun encryptStream(input: InputStream, output: OutputStream) {
        val dekBytes = ByteArray(DB_KEY_BYTES).also { secureRandom.nextBytes(it) }
        val wrappedDek: ByteArray
        synchronized(lock) {
            wrappedDek = encryptRawPayload(dekBytes)
        }
        try {
            val fileIv = ByteArray(12).also { secureRandom.nextBytes(it) }
            val fileCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            fileCipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(dekBytes, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, fileIv)
            )

            val dos = DataOutputStream(output)
            dos.writeInt(QUARANTINE_MAGIC)
            dos.writeShort(wrappedDek.size)
            dos.write(wrappedDek)
            dos.writeByte(fileIv.size)
            dos.write(fileIv)
            dos.flush()

            CipherOutputStream(output, fileCipher).use { cos ->
                val buf = ByteArray(STREAM_BUF_BYTES)
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    cos.write(buf, 0, read)
                }
                cos.flush()
            }
        } finally {
            dekBytes.fill(0)
        }
    }

    /**
     * Decrypts a stream written by [encryptStream], validating GCM authentication tags before finalizing.
     */
    fun decryptStream(input: InputStream, output: OutputStream) {
        val dis = DataInputStream(input)
        val magic = dis.readInt()
        require(magic == QUARANTINE_MAGIC) { "Invalid quarantine container header" }
        val wrappedDekLen = dis.readUnsignedShort()
        require(wrappedDekLen in 16..1024) { "Invalid wrapped DEK length" }
        val wrappedDek = ByteArray(wrappedDekLen)
        dis.readFully(wrappedDek)

        val fileIvLen = dis.readUnsignedByte()
        require(fileIvLen in 12..16) { "Invalid GCM IV length" }
        val fileIv = ByteArray(fileIvLen)
        dis.readFully(fileIv)

        val dekBytes: ByteArray
        synchronized(lock) {
            dekBytes = decryptRawPayload(wrappedDek)
        }
        try {
            val fileCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            fileCipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(dekBytes, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, fileIv)
            )
            CipherInputStream(input, fileCipher).use { cis ->
                val buf = ByteArray(STREAM_BUF_BYTES)
                while (true) {
                    val read = cis.read(buf)
                    if (read <= 0) break
                    output.write(buf, 0, read)
                }
                output.flush()
            }
        } finally {
            dekBytes.fill(0)
        }
    }

    private fun writeAtomically(target: File, content: String) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeText(content, Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(content, Charsets.UTF_8)
            tmp.delete()
        }
    }

    private fun encryptPayload(plaintext: ByteArray): String =
        Base64.encodeToString(encryptRawPayload(plaintext), Base64.NO_WRAP)

    private fun decryptPayload(encoded: String): ByteArray =
        decryptRawPayload(Base64.decode(encoded, Base64.NO_WRAP))

    private fun encryptRawPayload(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)
        val combined = ByteArray(1 + iv.size + ciphertext.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(ciphertext, 0, combined, 1 + iv.size, ciphertext.size)
        return combined
    }

    private fun decryptRawPayload(combined: ByteArray): ByteArray {
        require(combined.size > 13) { "Corrupted wrapped key payload" }
        val ivLength = combined[0].toInt() and 0xFF
        require(ivLength in 12..16 && combined.size > 1 + ivLength) { "Invalid GCM IV length" }
        val iv = combined.copyOfRange(1, 1 + ivLength)
        val ciphertext = combined.copyOfRange(1 + ivLength, combined.size)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val existing = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE
        )
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "kaao_vault_master_aes256_gcm"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val DB_KEY_BYTES = 32
        private const val STREAM_BUF_BYTES = 64 * 1024
        private const val QUARANTINE_MAGIC = 0x4B51544E // "KQTN"
        private const val WRAPPED_DB_KEY_FILE = "kaao_sqlcipher_key.enc"
    }
}
