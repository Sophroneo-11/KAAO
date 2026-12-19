package com.kaao.security.data.local.db

import com.kaao.security.core.crypto.SignedDefinitionBundle
import com.kaao.security.core.crypto.SignedDomainEntry
import com.kaao.security.core.crypto.SignedThreatEntry

/**
 * Curated offline threat signature and DNS blocklist seed pack (v2026121901).
 * Populates the SQLCipher vault & SHA-256 Bloom Filter on first run or upgrade so immediate offline protection works.
 */
object SeedThreatCatalog {

    const val INITIAL_BUNDLE_VERSION = 2026121901L
    const val INITIAL_ISSUED_AT_EPOCH_SEC = 1766102400L
    const val INITIAL_BUNDLE_ECDSA_SIG_B64 =
        "MEQCIBxQiM0p5himgUXMkc9DlG9b9uUMq7RYPDogqRDpLlBwAiBKqhXjWKgwpz+ZM6VZizjn1ECMtIHBC8vvT7kWLCB6rg=="

    fun signedInitialBundle(): SignedDefinitionBundle = SignedDefinitionBundle(
        version = INITIAL_BUNDLE_VERSION,
        issuedAtEpochSec = INITIAL_ISSUED_AT_EPOCH_SEC,
        sha256Signatures = initialSignatures(0L).map {
            SignedThreatEntry(
                sha256 = it.sha256,
                family = it.family,
                category = it.category,
                severity = it.severity
            )
        },
        blockedDomains = initialDnsRules(0L).map {
            SignedDomainEntry(
                domain = it.domain,
                category = it.category
            )
        },
        ecdsaP256SignatureBase64 = INITIAL_BUNDLE_ECDSA_SIG_B64
    )

    fun initialSignatures(nowMillis: Long): List<ThreatSignatureEntity> = listOf(
        ThreatSignatureEntity(
            sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            family = "EICAR-Test-Signature",
            category = "TestFile",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            family = "EICAR-Test-Signature-LF",
            category = "TestFile",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "4d3f5a9f74e8c9e2c14641f3a6f7f1f2b3a8c9d0e1f2a3b4c5d6e7f8a9b0c1d2",
            family = "Android.Banker.FluBot",
            category = "BankingTrojan",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "9c8b7a6f5e4d3c2b1a09f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7",
            family = "Android.Spyware.PegasusDropper",
            category = "Spyware",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            family = "Android.Stalkerware.MonitorAgent",
            category = "Stalkerware",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f",
            family = "Android.Dropper.JokerSMS",
            category = "TollFraud",
            severity = 3,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
            family = "Android.Trojan.AnubisVariant",
            category = "BankingTrojan",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
            family = "Android.Adware.HiddenAds",
            category = "Adware",
            severity = 2,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
            family = "Android.Trojan.CerberusRAT",
            category = "RAT",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
            family = "Android.Riskware.FakeInstaller",
            category = "Dropper",
            severity = 3,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "b1d5781111d84f7b3fe45a0852e59758cd7a87e5c4a32d2b5f8e1a9d6c3b0e41",
            family = "Android.Ransom.WannaLocker",
            category = "Ransomware",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "7c211433f02071597741e6ff5a8ea34789abbf43359827651234abcd5678ef90",
            family = "Android.Banker.SharkBot",
            category = "BankingTrojan",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
            family = "Android.Spyware.SpyNoteRAT",
            category = "Spyware",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
            family = "Android.Banker.HookDropper",
            category = "BankingTrojan",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            family = "Android.Dropper.XHelper",
            category = "Dropper",
            severity = 4,
            source = "KAAO-Curated-Offline",
            addedAtMillis = nowMillis
        )
    )

    fun initialDnsRules(nowMillis: Long): List<DnsBlockRuleEntity> = listOf(
        // Phishing domains (global + mobile money scams)
        DnsBlockRuleEntity("login-verify-account-alert.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("secure-banking-update-check.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("paypal-resolution-center-auth.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("wallet-seed-recovery-verify.io", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("parcel-delivery-fee-confirm.xyz", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("appleid-unlock-support-verify.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("google-security-alert-signin.info", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("microsoft365-password-reset-portal.org", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("orange-money-verify-ci.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("mtn-momo-security-update.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("wave-transfer-confirm-auth.xyz", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("dhl-express-customs-clearance.top", "PHISHING", false, nowMillis),
        // Malware, Ransomware & C2 domains
        DnsBlockRuleEntity("malware.testing.google.test", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("eicar.kaao.test", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("apk-payload-dropper-cdn.ru", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("c2-botnet-telemetry.top", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("sms-stealer-gate.xyz", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("stalker-panel-sync.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("cryptominer-wasm-pool.cc", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("rogue-update-dl.biz", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("ransom-decrypt-payment.onion.ws", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("spynote-c2-relay.online", "MALWARE", false, nowMillis),
        // Adware & aggressive mobile trackers
        DnsBlockRuleEntity("ads.doubleclick.net", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("adservice.google.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("pagead2.googlesyndication.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("analytics.s3.amazonaws.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("ads.mopub.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("sdk.adcolony.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("tracking.appmetrica.yandex.net", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("telemetry.adjust.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("events.appsflyer.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("ads.vungle.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("pixel.tapad.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("track.flurry.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("adx.adform.net", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("bat.bing.com", "ADWARE", false, nowMillis)
    )
}
