package com.kaao.security.engine.antivirus

import android.content.Context
import com.kaao.security.core.crypto.HashUtils
import com.kaao.security.core.crypto.KeystorePassphraseManager
import com.kaao.security.data.local.db.QuarantineDao
import com.kaao.security.data.local.db.QuarantineItemEntity
import com.kaao.security.domain.model.QuarantineActionResult
import com.kaao.security.domain.model.QuarantineItemType
import com.kaao.security.domain.model.ThreatFinding
import com.kaao.security.domain.model.ThreatSeverity
import com.kaao.security.domain.model.ThreatSource
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.InputStream
import java.io.OutputStream

class QuarantineRepositoryTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun quarantineAndRestoreFileEncryptsContainerAndVerifiesIntegrity() = runTest {
        val filesDir = tempFolder.newFolder("app_files")
        val downloadDir = tempFolder.newFolder("downloads")
        val maliciousFile = File(downloadDir, "eicar_test.bin").apply {
            writeText("X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*")
        }
        val expectedHash = HashUtils.sha256FileHex(maliciousFile)!!

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns filesDir

        val storedEntities = mutableMapOf<String, QuarantineItemEntity>()
        val dao = mockk<QuarantineDao>()
        every { dao.observeAll() } returns flowOf(emptyList())
        coEvery { dao.upsert(any()) } answers {
            val entity = firstArg<QuarantineItemEntity>()
            storedEntities[entity.id] = entity
        }
        coEvery { dao.findById(any()) } answers {
            storedEntities[firstArg()]
        }
        coEvery { dao.deleteById(any()) } answers {
            storedEntities.remove(firstArg())
        }

        // Simulate envelope stream XOR transformation in JVM unit test without AndroidKeyStore
        val crypto = mockk<KeystorePassphraseManager>()
        every { crypto.encryptStream(any(), any()) } answers {
            val input = firstArg<InputStream>()
            val output = secondArg<OutputStream>()
            val bytes = input.readBytes().map { (it.toInt() xor 0x5A).toByte() }.toByteArray()
            output.write(bytes)
        }
        every { crypto.decryptStream(any(), any()) } answers {
            val input = firstArg<InputStream>()
            val output = secondArg<OutputStream>()
            val bytes = input.readBytes().map { (it.toInt() xor 0x5A).toByte() }.toByteArray()
            output.write(bytes)
        }

        val repo = QuarantineRepository(context, dao, crypto)
        val finding = ThreatFinding(
            id = "file-eicar-1",
            title = "eicar_test.bin",
            packageName = null,
            filePath = maliciousFile.absolutePath,
            sha256 = expectedHash,
            family = "EICAR-Test-File",
            severity = ThreatSeverity.CRITICAL,
            riskScore = 100,
            reasons = listOf("Matched EICAR SHA-256"),
            source = ThreatSource.DOWNLOADS_OBSERVER,
            detectedAtMillis = 1_700_000_000_000L
        )

        val qResult = repo.quarantineFinding(finding)
        assertTrue(qResult is QuarantineActionResult.Success)
        assertFalse("Original file must be removed after encryption", maliciousFile.exists())

        val entity = storedEntities["file-eicar-1"]!!
        assertEquals(QuarantineItemType.FILE.name, entity.itemType)
        val container = File(File(filesDir, "quarantine"), entity.containerFileName!!)
        assertTrue("Encrypted quarantine container must exist", container.exists())

        val restoreResult = repo.restoreItem("file-eicar-1")
        assertTrue(restoreResult is QuarantineActionResult.Success)
        assertFalse("Quarantine container must be shredded after restore", container.exists())
        coVerify { dao.deleteById("file-eicar-1") }
    }

    @Test
    fun quarantineAppRecordsRemediationLedgerEntryAndShredsCleanly() = runTest {
        val filesDir = tempFolder.newFolder("app_files_2")
        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns filesDir

        val dao = mockk<QuarantineDao>()
        every { dao.observeAll() } returns flowOf(emptyList())
        val entitySlot = slot<QuarantineItemEntity>()
        coEvery { dao.upsert(capture(entitySlot)) } returns Unit
        coEvery { dao.findById("pkg-spy-1") } answers { entitySlot.captured }
        coEvery { dao.deleteById("pkg-spy-1") } returns Unit

        val repo = QuarantineRepository(context, dao, mockk(relaxed = true))
        val finding = ThreatFinding(
            id = "pkg-spy-1",
            title = "EvilSpy",
            packageName = "com.evil.spy",
            filePath = null,
            sha256 = "abcd1234",
            family = "Heuristic.Android.SpywareExfil",
            severity = ThreatSeverity.HIGH,
            riskScore = 82,
            reasons = listOf("Telegram bot exfil"),
            source = ThreatSource.STATIC_APK_HEURISTIC,
            detectedAtMillis = 1_700_000_000_000L
        )

        val res = repo.quarantineFinding(finding)
        assertTrue(res is QuarantineActionResult.Success)
        assertEquals(QuarantineItemType.APP_REMEDIATION.name, entitySlot.captured.itemType)

        val shredRes = repo.shredItem("pkg-spy-1")
        assertTrue(shredRes is QuarantineActionResult.Success)
        coVerify { dao.deleteById("pkg-spy-1") }
    }
}
