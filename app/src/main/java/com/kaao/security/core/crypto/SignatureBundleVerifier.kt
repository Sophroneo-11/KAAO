package com.kaao.security.core.crypto

import kotlinx.serialization.Serializable
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.inject.Inject
import javax.inject.Singleton

@Serializable
data class SignedDefinitionBundle(
    val version: Long,
    val issuedAtEpochSec: Long,
    val sha256Signatures: List<SignedThreatEntry>,
    val blockedDomains: List<SignedDomainEntry>,
    val ecdsaP256SignatureBase64: String,
    val baseVersion: Long = 0L,
    val isDelta: Boolean = false,
    val revokedSha256Hashes: List<String> = emptyList(),
    val revokedDomains: List<String> = emptyList(),
    val allowlistedSha256Hashes: List<String> = emptyList()
)

@Serializable
data class SignedThreatEntry(
    val sha256: String,
    val family: String,
    val category: String,
    val severity: Int
)

@Serializable
data class SignedDomainEntry(
    val domain: String,
    val category: String
)

sealed interface BundleVerificationResult {
    data class Verified(
        val version: Long,
        val signatureCount: Int,
        val domainCount: Int,
        val revokedCount: Int = 0,
        val isDelta: Boolean = false
    ) : BundleVerificationResult
    data class Rejected(val reason: String) : BundleVerificationResult
}

/**
 * Verifies signed threat & DNS definition bundles using ECDSA over NIST P-256 (SHA256withECDSA)
 * with strict anti-rollback, replay protection, and incremental delta chain enforcement.
 */
@Singleton
class SignatureBundleVerifier @Inject constructor() {

    fun verify(
        bundle: SignedDefinitionBundle,
        currentInstalledVersion: Long,
        publicKeyBase64: String = DEFAULT_PINNED_P256_PUBLIC_KEY_B64,
        allowSameVersionBootstrap: Boolean = false
    ): BundleVerificationResult {
        if (bundle.version <= 0L || bundle.issuedAtEpochSec <= 0L) {
            return BundleVerificationResult.Rejected("Invalid bundle version or timestamp")
        }
        if (allowSameVersionBootstrap) {
            if (bundle.version < currentInstalledVersion) {
                return BundleVerificationResult.Rejected(
                    "Anti-rollback check failed: bundle v${bundle.version} < installed v$currentInstalledVersion"
                )
            }
        } else if (currentInstalledVersion > 0L && bundle.version <= currentInstalledVersion) {
            return BundleVerificationResult.Rejected(
                "Anti-rollback/replay check failed: bundle v${bundle.version} <= installed v$currentInstalledVersion"
            )
        }
        if (bundle.isDelta) {
            if (currentInstalledVersion <= 0L) {
                return BundleVerificationResult.Rejected(
                    "Cannot apply incremental delta v${bundle.version} without an installed base bundle"
                )
            }
            if (bundle.baseVersion != currentInstalledVersion) {
                return BundleVerificationResult.Rejected(
                    "Incremental delta chain mismatch: requires base v${bundle.baseVersion}, installed v$currentInstalledVersion"
                )
            }
        }
        if (bundle.ecdsaP256SignatureBase64.isBlank()) {
            return BundleVerificationResult.Rejected("Missing ECDSA-P256 signature")
        }

        val canonicalBytes = canonicalPayload(bundle).toByteArray(Charsets.UTF_8)
        val verified = runCatching {
            val publicKey = decodeX509EcPublicKey(publicKeyBase64)
            val signatureBytes = Base64.getDecoder().decode(bundle.ecdsaP256SignatureBase64)
            val verifier = Signature.getInstance(ECDSA_ALGORITHM)
            verifier.initVerify(publicKey)
            verifier.update(canonicalBytes)
            verifier.verify(signatureBytes)
        }.getOrElse { error ->
            return BundleVerificationResult.Rejected(
                "ECDSA-P256 verification error: ${error.message ?: "invalid key or signature"}"
            )
        }

        val revokedCount = bundle.revokedSha256Hashes.size +
            bundle.revokedDomains.size +
            bundle.allowlistedSha256Hashes.size

        return if (verified) {
            BundleVerificationResult.Verified(
                version = bundle.version,
                signatureCount = bundle.sha256Signatures.size,
                domainCount = bundle.blockedDomains.size,
                revokedCount = revokedCount,
                isDelta = bundle.isDelta
            )
        } else {
            BundleVerificationResult.Rejected("ECDSA-P256 cryptographic signature mismatch")
        }
    }

    fun canonicalPayload(bundle: SignedDefinitionBundle): String {
        val hasV2IncrementalFields = bundle.isDelta ||
            bundle.baseVersion != 0L ||
            bundle.revokedSha256Hashes.isNotEmpty() ||
            bundle.revokedDomains.isNotEmpty() ||
            bundle.allowlistedSha256Hashes.isNotEmpty()

        val sb = StringBuilder()
        if (hasV2IncrementalFields) {
            sb.append("KAAO-DEF-V2|")
            sb.append(bundle.version).append('|')
            sb.append(bundle.baseVersion).append('|')
            sb.append(bundle.isDelta).append('|')
            sb.append(bundle.issuedAtEpochSec).append('|')
        } else {
            sb.append("KAAO-DEF-V1|")
            sb.append(bundle.version).append('|')
            sb.append(bundle.issuedAtEpochSec).append('|')
        }
        bundle.sha256Signatures
            .sortedBy { it.sha256.lowercase() }
            .forEach { entry ->
                sb.append(entry.sha256.lowercase())
                    .append(':')
                    .append(entry.family)
                    .append(':')
                    .append(entry.category)
                    .append(':')
                    .append(entry.severity)
                    .append(';')
            }
        sb.append('|')
        bundle.blockedDomains
            .sortedBy { it.domain.lowercase() }
            .forEach { domain ->
                sb.append(domain.domain.lowercase())
                    .append(':')
                    .append(domain.category)
                    .append(';')
            }
        if (hasV2IncrementalFields) {
            sb.append('|')
            bundle.revokedSha256Hashes
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() }
                .sorted()
                .forEach { sb.append(it).append(';') }
            sb.append('|')
            bundle.revokedDomains
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() }
                .sorted()
                .forEach { sb.append(it).append(';') }
            sb.append('|')
            bundle.allowlistedSha256Hashes
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() }
                .sorted()
                .forEach { sb.append(it).append(';') }
        }
        return sb.toString()
    }

    private fun decodeX509EcPublicKey(base64Spki: String): PublicKey {
        val keyBytes = Base64.getDecoder().decode(base64Spki)
        val spec = X509EncodedKeySpec(keyBytes)
        return KeyFactory.getInstance("EC").generatePublic(spec)
    }

    companion object {
        const val ECDSA_ALGORITHM = "SHA256withECDSA"

        /**
         * Pinned NIST P-256 (secp256r1) X.509 SPKI public key for KAAO definition releases.
         */
        const val DEFAULT_PINNED_P256_PUBLIC_KEY_B64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvLyWLBLeLrrcUPK2MlDHWfgWjHbM" +
                "OOrVvT1rVIf/8H3+SFuL5znzLr48tArnSXFdH03tdZAc4mUzcqNPfvxQXw=="
    }
}
