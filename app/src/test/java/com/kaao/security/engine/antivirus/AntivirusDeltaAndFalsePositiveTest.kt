package com.kaao.security.engine.antivirus

import android.content.Context
import com.kaao.security.core.crypto.BundleVerificationResult
import com.kaao.security.core.crypto.SignatureBundleVerifier
import com.kaao.security.core.crypto.SignedDefinitionBundle
import com.kaao.security.core.crypto.SignedDomainEntry
import com.kaao.security.core.crypto.SignedThreatEntry
import com.kaao.security.data.local.db.DnsBlockRuleDao
import com.kaao.security.data.local.db.DnsBlockRuleEntity
import com.kaao.security.data.local.db.ScanHistoryDao
import com.kaao.security.data.local.db.SeedThreatCatalog
import com.kaao.security.data.local.db.ThreatSignatureDao
import com.kaao.security.data.local.db.ThreatSignatureEntity
import com.kaao.security.data.local.db.WhitelistDao
import com.kaao.security.data.local.prefs.KaaoPreferencesRepository
import com.kaao.security.data.local.prefs.KaaoSettings
import com.kaao.security.data.remote.CloudReputationEngine
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class AntivirusDeltaAndFalsePositiveTest {

    @Test
    fun incrementalUpdateDeduplicatesEnforcesFalsePositiveControlsAndProtectsCoreInfra() = runTest {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val keyPair = kpg.generateKeyPair()
        val pubB64 = Base64.getEncoder().encodeToString(keyPair.public.encoded)
        val verifier = SignatureBundleVerifier()

        val validMalwareHash = "dc269fb42bd76f15c0bd9178077e3b5b76e7f57a6e7c1af864463a822fd3594a"
        val placeholderHash = "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"

        val unsignedDelta = SignedDefinitionBundle(
            version = 2026121903L,
            baseVersion = 2026121902L,
            isDelta = true,
            issuedAtEpochSec = 1766120000L,
            sha256Signatures = listOf(
                SignedThreatEntry(validMalwareHash.uppercase(), "SpyNote.Low", "Spyware", 3),
                SignedThreatEntry(validMalwareHash, "Android.Spyware.SpyNote", "Spyware", 4),
                SignedThreatEntry(placeholderHash, "Legacy.FP", "Adware", 2),
                SignedThreatEntry("not-a-valid-sha256", "Bad", "Malware", 4)
            ),
            blockedDomains = listOf(
                SignedDomainEntry("cloudflare-dns.com", "MALWARE"),
                SignedDomainEntry("brag.localto.net.", "MALWARE"),
                SignedDomainEntry("BRAG.LOCALTO.NET", "MALWARE"),
                SignedDomainEntry("user-custom-allowed.example", "ADWARE")
            ),
            revokedSha256Hashes = listOf("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"),
            revokedDomains = listOf("deprecated-fp.example"),
            allowlistedSha256Hashes = listOf(placeholderHash),
            ecdsaP256SignatureBase64 = ""
        )
        val canonical = verifier.canonicalPayload(unsignedDelta).toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance(SignatureBundleVerifier.ECDSA_ALGORITHM)
        signer.initSign(keyPair.private)
        signer.update(canonical)
        val delta = unsignedDelta.copy(
            ecdsaP256SignatureBase64 = Base64.getEncoder().encodeToString(signer.sign())
        )

        val storedHashes = mutableListOf(validMalwareHash)
        val sigDao = mockk<ThreatSignatureDao>(relaxed = true)
        every { sigDao.observeCount() } returns flowOf(1)
        coEvery { sigDao.getAllHashes() } returns storedHashes
        val upsertedSigs = slot<List<ThreatSignatureEntity>>()
        coEvery { sigDao.upsertAll(capture(upsertedSigs)) } returns Unit

        val dnsDao = mockk<DnsBlockRuleDao>(relaxed = true)
        coEvery { dnsDao.getAll() } returns listOf(
            DnsBlockRuleEntity("user-custom-allowed.example", "CUSTOM_ALLOW", isUserCustom = true, addedAtMillis = 1L)
        )
        val upsertedDomains = slot<List<DnsBlockRuleEntity>>()
        coEvery { dnsDao.upsertAll(capture(upsertedDomains)) } returns Unit

        val prefs = mockk<KaaoPreferencesRepository>(relaxed = true)
        coEvery { prefs.getSettings() } returns KaaoSettings(definitionVersion = 2026121902L)

        val repo = AntivirusRepository(
            context = mockk<Context>(relaxed = true),
            threatSignatureDao = sigDao,
            scanHistoryDao = mockk<ScanHistoryDao>(relaxed = true),
            whitelistDao = mockk<WhitelistDao>(relaxed = true),
            dnsBlockRuleDao = dnsDao,
            prefs = prefs,
            bloomFilter = Sha256BloomFilter(),
            staticApkAnalyzer = StaticApkAnalyzer(),
            stalkerwareAuditor = mockk(relaxed = true),
            cloudReputationEngine = mockk<CloudReputationEngine>(relaxed = true),
            signatureBundleVerifier = verifier,
            json = Json { ignoreUnknownKeys = true }
        )

        val result = repo.verifyAndApplySignedBundle(delta, publicKeyBase64 = pubB64)
        assertTrue(result is BundleVerificationResult.Verified)

        // Deduplicated to 1 valid malware signature; invalid & placeholder hashes filtered out; max severity kept
        assertEquals(1, upsertedSigs.captured.size)
        assertEquals(validMalwareHash, upsertedSigs.captured.first().sha256)
        assertEquals(4, upsertedSigs.captured.first().severity)

        // Protected infra domain (cloudflare-dns.com) & user-custom rule excluded; duplicate domain merged
        assertEquals(1, upsertedDomains.captured.size)
        assertEquals("brag.localto.net", upsertedDomains.captured.first().domain)
        assertFalse(SeedThreatCatalog.DEPRECATED_PLACEHOLDER_HASHES.contains(validMalwareHash))

        coVerify { sigDao.deleteByHashes(match { it.contains(placeholderHash) }) }
        coVerify { dnsDao.deleteNonCustomByDomains(match { it.contains("deprecated-fp.example") }) }
        coVerify { prefs.updateDefinitionMetadata(2026121903L, any()) }
    }
}
