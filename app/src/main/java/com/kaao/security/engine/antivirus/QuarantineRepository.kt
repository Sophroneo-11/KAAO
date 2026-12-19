package com.kaao.security.engine.antivirus

import android.content.Context
import android.os.Environment
import com.kaao.security.core.crypto.HashUtils
import com.kaao.security.core.crypto.KeystorePassphraseManager
import com.kaao.security.data.local.db.QuarantineDao
import com.kaao.security.data.local.db.QuarantineItemEntity
import com.kaao.security.domain.model.QuarantineActionResult
import com.kaao.security.domain.model.QuarantineItem
import com.kaao.security.domain.model.QuarantineItemType
import com.kaao.security.domain.model.ThreatFinding
import com.kaao.security.domain.model.ThreatSeverity
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

/**
 * AES-256-GCM Encrypted Quarantine Vault backed by Android Keystore + SQLCipher 4.6.1.
 * - Suspicious files (APKs, EICAR, droppers, DEX/BIN) are encrypted into private non-executable
 *   `.kqtn` containers inside `filesDir/quarantine/` and removed from shared storage.
 * - Installed third-party apps (protected by the Android sandbox from silent deletion) are logged as
 *   guided remediation records until verified uninstalled.
 */
@Singleton
class QuarantineRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val quarantineDao: QuarantineDao,
    private val keystorePassphraseManager: KeystorePassphraseManager
) {
    val quarantineItemsFlow: Flow<List<QuarantineItem>> = quarantineDao.observeAll().map { list ->
        list.map { it.toDomain() }
    }

    suspend fun quarantineFinding(finding: ThreatFinding): QuarantineActionResult =
        withContext(Dispatchers.IO) {
            val filePath = finding.filePath
            if (finding.packageName == null && !filePath.isNullOrBlank()) {
                val sourceFile = File(filePath)
                if (!sourceFile.exists() || !sourceFile.isFile || !sourceFile.canRead()) {
                    return@withContext QuarantineActionResult.Failure(
                        "File is no longer accessible at $filePath"
                    )
                }

                val quarantineDir = getQuarantineDir()
                val containerName = "${UUID.randomUUID()}.kqtn"
                val containerFile = File(quarantineDir, containerName)

                val originalSize = sourceFile.length()
                val encryptedOk = runCatching {
                    FileInputStream(sourceFile).use { fis ->
                        FileOutputStream(containerFile).use { fos ->
                            keystorePassphraseManager.encryptStream(fis, fos)
                        }
                    }
                    containerFile.exists() && containerFile.length() > 0L
                }.getOrDefault(false)

                if (!encryptedOk) {
                    runCatching { containerFile.delete() }
                    return@withContext QuarantineActionResult.Failure(
                        "Failed to encrypt file into Quarantine Vault"
                    )
                }

                val deletedOriginal = runCatching { sourceFile.delete() }.getOrDefault(false)
                if (!deletedOriginal) {
                    runCatching { containerFile.delete() }
                    return@withContext QuarantineActionResult.Failure(
                        "Encrypted copy created, but Android denied deleting the original file. Grant All Files Access or delete manually."
                    )
                }

                quarantineDao.upsert(
                    QuarantineItemEntity(
                        id = finding.id,
                        itemType = QuarantineItemType.FILE.name,
                        title = finding.title,
                        packageName = null,
                        originalPath = filePath,
                        containerFileName = containerName,
                        sha256 = finding.sha256,
                        family = finding.family,
                        severity = finding.severity.weight,
                        sizeBytes = originalSize,
                        reasonSummary = finding.reasons.firstOrNull() ?: finding.family,
                        quarantinedAtMillis = System.currentTimeMillis()
                    )
                )
                return@withContext QuarantineActionResult.Success(
                    "${finding.title} encrypted (AES-256-GCM) and isolated in Quarantine Vault."
                )
            } else if (!finding.packageName.isNullOrBlank()) {
                quarantineDao.upsert(
                    QuarantineItemEntity(
                        id = finding.id,
                        itemType = QuarantineItemType.APP_REMEDIATION.name,
                        title = finding.title,
                        packageName = finding.packageName,
                        originalPath = filePath,
                        containerFileName = null,
                        sha256 = finding.sha256,
                        family = finding.family,
                        severity = finding.severity.weight,
                        sizeBytes = filePath?.let { runCatching { File(it).length() }.getOrDefault(0L) } ?: 0L,
                        reasonSummary = finding.reasons.firstOrNull() ?: finding.family,
                        quarantinedAtMillis = System.currentTimeMillis()
                    )
                )
                return@withContext QuarantineActionResult.Success(
                    "${finding.title} added to Remediation Ledger. Use Uninstall to remove the package."
                )
            } else {
                QuarantineActionResult.Failure("No file path or package identifier available to quarantine")
            }
        }

    suspend fun restoreItem(itemId: String): QuarantineActionResult = withContext(Dispatchers.IO) {
        val entity = quarantineDao.findById(itemId)
            ?: return@withContext QuarantineActionResult.Failure("Quarantine record not found")

        if (entity.itemType == QuarantineItemType.APP_REMEDIATION.name) {
            quarantineDao.deleteById(itemId)
            return@withContext QuarantineActionResult.Success(
                "${entity.title} removed from remediation ledger."
            )
        }

        val containerName = entity.containerFileName
            ?: return@withContext QuarantineActionResult.Failure("Missing quarantine container reference")
        val containerFile = File(getQuarantineDir(), containerName)
        if (!containerFile.exists()) {
            quarantineDao.deleteById(itemId)
            return@withContext QuarantineActionResult.Failure("Encrypted container missing on disk")
        }

        val targetFile = resolveSafeRestoreTarget(entity)
        val restoredOk = runCatching {
            targetFile.parentFile?.mkdirs()
            FileInputStream(containerFile).use { fis ->
                FileOutputStream(targetFile).use { fos ->
                    keystorePassphraseManager.decryptStream(fis, fos)
                }
            }
            val restoredHash = HashUtils.sha256FileHex(targetFile)
            restoredHash == entity.sha256
        }.getOrDefault(false)

        if (!restoredOk) {
            runCatching { targetFile.delete() }
            return@withContext QuarantineActionResult.Failure(
                "Decryption or SHA-256 integrity check failed; file kept in quarantine."
            )
        }

        secureDeleteFile(containerFile)
        quarantineDao.deleteById(itemId)
        QuarantineActionResult.Success("Restored ${entity.title} to ${targetFile.absolutePath}")
    }

    suspend fun shredItem(itemId: String): QuarantineActionResult = withContext(Dispatchers.IO) {
        val entity = quarantineDao.findById(itemId)
            ?: return@withContext QuarantineActionResult.Failure("Quarantine record not found")

        if (!entity.containerFileName.isNullOrBlank()) {
            val containerFile = File(getQuarantineDir(), entity.containerFileName)
            if (containerFile.exists()) {
                secureDeleteFile(containerFile)
            }
        }
        quarantineDao.deleteById(itemId)
        QuarantineActionResult.Success("Permanently shredded ${entity.title} from Quarantine Vault.")
    }

    /**
     * Reconciles APP_REMEDIATION records against PackageManager after the user uninstalls an app.
     */
    suspend fun reconcileUninstalledApps(): Int = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val items = quarantineDao.getAll()
        var cleared = 0
        for (item in items) {
            if (item.itemType == QuarantineItemType.APP_REMEDIATION.name && !item.packageName.isNullOrBlank()) {
                val stillInstalled = runCatching { pm.getPackageInfo(item.packageName, 0) }.isSuccess
                if (!stillInstalled) {
                    quarantineDao.deleteById(item.id)
                    cleared++
                }
            }
        }
        cleared
    }

    private fun resolveSafeRestoreTarget(entity: QuarantineItemEntity): File {
        val orig = entity.originalPath?.let { File(it) }
        if (orig != null && orig.parentFile?.canWrite() == true) {
            return orig
        }
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val restoredDir = File(downloads ?: context.filesDir, "KAAO_Restored")
        val fallbackName = entity.title.ifBlank { "restored_${entity.sha256.take(8)}.bin" }
        return File(restoredDir, fallbackName)
    }

    private fun secureDeleteFile(file: File) {
        runCatching {
            if (file.exists() && file.isFile) {
                val len = file.length()
                if (len in 1L..MAX_SHRED_OVERWRITE_BYTES) {
                    RandomAccessFile(file, "rw").use { raf ->
                        raf.seek(0L)
                        val zeroBuf = ByteArray(8192)
                        var remaining = len
                        while (remaining > 0L) {
                            val chunk = minOf(zeroBuf.size.toLong(), remaining).toInt()
                            raf.write(zeroBuf, 0, chunk)
                            remaining -= chunk
                        }
                    }
                }
                file.delete()
            }
        }
    }

    private fun getQuarantineDir(): File =
        File(context.filesDir, QUARANTINE_DIR_NAME).apply { mkdirs() }

    private fun QuarantineItemEntity.toDomain(): QuarantineItem {
        val sev = when (severity) {
            4 -> ThreatSeverity.CRITICAL
            3 -> ThreatSeverity.HIGH
            2 -> ThreatSeverity.MEDIUM
            1 -> ThreatSeverity.LOW
            else -> ThreatSeverity.SAFE
        }
        val type = if (itemType == QuarantineItemType.APP_REMEDIATION.name) {
            QuarantineItemType.APP_REMEDIATION
        } else {
            QuarantineItemType.FILE
        }
        return QuarantineItem(
            id = id,
            itemType = type,
            title = title,
            packageName = packageName,
            originalPath = originalPath,
            sha256 = sha256,
            family = family,
            severity = sev,
            sizeBytes = sizeBytes,
            reasonSummary = reasonSummary,
            quarantinedAtMillis = quarantinedAtMillis
        )
    }

    companion object {
        private const val QUARANTINE_DIR_NAME = "quarantine"
        private const val MAX_SHRED_OVERWRITE_BYTES = 128L * 1024L * 1024L
    }
}
