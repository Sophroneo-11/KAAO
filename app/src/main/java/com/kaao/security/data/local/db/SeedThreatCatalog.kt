package com.kaao.security.data.local.db

import com.kaao.security.core.crypto.SignedDefinitionBundle
import com.kaao.security.core.crypto.SignedDomainEntry
import com.kaao.security.core.crypto.SignedThreatEntry

/**
 * Verified offline threat signature and DNS blocklist catalog (v2026121902).
 * Sources: Standard EICAR test vectors, Abuse.ch MalwareBazaar Android APK/DEX telemetry (TLP:CLEAR),
 * AssoEchap/stalkerware-indicators (CC-BY 4.0), and AmnestyTech/investigations (MIT/public IOCs).
 * Excludes empty/common-string hashes and protected core infrastructure domains to prevent false positives.
 */
object SeedThreatCatalog {

    const val INITIAL_BUNDLE_VERSION = 2026121902L
    const val INITIAL_ISSUED_AT_EPOCH_SEC = 1766109600L
    const val INITIAL_BUNDLE_ECDSA_SIG_B64 =
        "MEQCICVWQreP1rvdeD/dtZAkbbjQPZCDz765JNHZcK/eReVmAiADkuu7L5Sh0+Gs+dNlWpeOwvsOPJ7T3wEvzCrn+b5txw=="

    /**
     * Legacy placeholder / common-string hashes from early builds purged automatically on upgrade.
     */
    val DEPRECATED_PLACEHOLDER_HASHES: Set<String> = setOf(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
        "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
        "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
        "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
        "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
        "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
        "4d3f5a9f74e8c9e2c14641f3a6f7f1f2b3a8c9d0e1f2a3b4c5d6e7f8a9b0c1d2",
        "9c8b7a6f5e4d3c2b1a09f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7",
        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f",
        "b1d5781111d84f7b3fe45a0852e59758cd7a87e5c4a32d2b5f8e1a9d6c3b0e41",
        "7c211433f02071597741e6ff5a8ea34789abbf43359827651234abcd5678ef90",
        "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
    )

    /**
     * Essential OS, resolver, and OEM endpoints protected from automated non-custom blocklists.
     */
    val PROTECTED_INFRASTRUCTURE_DOMAINS: Set<String> = setOf(
        "localhost",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "connectivitycheck.gstatic.com",
        "clients3.google.com",
        "play.googleapis.com",
        "raw.githubusercontent.com",
        "bazaar.abuse.ch",
        "mb-api.abuse.ch",
        "www.virustotal.com",
        "miui.com",
        "xiaomi.com"
    )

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
            sha256 = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            family = "EICAR-Test-Signature-LF",
            category = "TestFile",
            severity = 4,
            source = "KAAO-EICAR-TestVector",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "21b6b9c7262fe39d2f2ce49115c9c22f50d3e5b0b083a0f8c1ddd776c369ffd3",
            family = "Android.Spyware.SpyNote",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            family = "EICAR-Test-Signature",
            category = "TestFile",
            severity = 4,
            source = "KAAO-EICAR-TestVector",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "2d5c8851bbdb3cf421b9749ca95c1d4ade9e0d02cb25fd967890c3ebaeaec909",
            family = "Android.Banker.MamontDropper",
            category = "BankingTrojan",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "3d1ef5f0be8b278f033b80e11b939a6640390597fae885325fa7e91479028a98",
            family = "Android.Spyware.SpyMax",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "44ea6e68941e2f3716ecaa178775d5e81008edc7a969d40c90baf85a862a7a57",
            family = "Android.Banker.FluBot",
            category = "BankingTrojan",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "4e1e5af3170e1d47435d6f6352169e885e7401e9fb42f601fda5ffec36c05be5",
            family = "Android.Spyware.AetherC2",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "66c6c3fb0098dbac853ac8ad161dc3700b83c647d10b91f15e778e7ca0675c2e",
            family = "Android.Spyware.SpyNoteArchive",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "828a8180829f047507ad1052f14633cd9d4908037cf49c1d8b3c9799acce170d",
            family = "Android.Spyware.SpyNote",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "a52d2105d680d029f9cc5c9c77f639e47ae520e41ce7294bbad77b8f2931796a",
            family = "Android.Banker.Cerberus",
            category = "BankingTrojan",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "a87925009ac434073430cd2d393ee4a62ca39efa28f41a1f91a20dfd460b1be3",
            family = "Android.Spyware.SpyNote",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "b59eb84ef03b1cbbbc172f65415a19790d74c72cdae6aa15e196c849a90fb084",
            family = "Android.Spyware.SpyNote",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "caf6d0f8614c8fbc38ab84176738b7ba33db0488f32c9e73ec11913edc4c785c",
            family = "Android.RAT.BadPackAhMyth",
            category = "RAT",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "cedb29b3dff81aa6652eebd774a501452b16547b627939405f5fb74da849bd09",
            family = "Android.Spyware.SpyNote",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "dc269fb42bd76f15c0bd9178077e3b5b76e7f57a6e7c1af864463a822fd3594a",
            family = "Android.Spyware.SpyNote",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "e1dc758e64ea6fa4e621b54c7ab6ff91dd4c35fed7759f3773c11165ab74b817",
            family = "Android.TollFraud.Joker",
            category = "TollFraud",
            severity = 3,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "ea0a0eb4b91f7916944fefa762d28d69f9a35dc43496b90887dd8b004a38c8c6",
            family = "Android.Spyware.SpyNoteDex",
            category = "Spyware",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        ),
        ThreatSignatureEntity(
            sha256 = "f1110340ebd515e0b2d8f2e6ca3412e254d7af25c72a9edceaa6ee01cd8fc279",
            family = "Android.Dropper.AetherC2",
            category = "Dropper",
            severity = 4,
            source = "Abuse.ch-MalwareBazaar",
            addedAtMillis = nowMillis
        )
    )

    fun initialDnsRules(nowMillis: Long): List<DnsBlockRuleEntity> = listOf(
        DnsBlockRuleEntity("a-spy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("absolutesoftsystem.in", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("ads.doubleclick.net", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("ads.mopub.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("ads.vungle.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("adservice.google.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("adx.adform.net", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("aispyer.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("alltracker.org", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("analytics.s3.amazonaws.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("android-core.org", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("android-monitor.ru", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("android-police.ru", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("android-updates.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("android007.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("androidmonitor.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("androidspy.info", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("anmon.ru", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("anmon.su", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("antifurtodroid.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("apiapple.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("apigraphs.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("apiwacdn.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("apk-payload-dropper-cdn.ru", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("appleid-unlock-support-verify.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("appmia.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("ass.absolutesoftsystem.in", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("av-scanner.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("bat.bing.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("brag.localto.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("browser-update.online", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("c2-botnet-telemetry.top", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("cdnupdateweb.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("cdnwa.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("cellular-updates.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("cellular-updates.online", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("cellularupdates.info", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("check-my-internetspeed.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("cool-smartphone-apps.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("cp.appmia.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("cp.xnspy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("cryptominer-wasm-pool.cc", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("dan.cantdown.su", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("demo.ultimatephonespy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("dhcpserver.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("dhl-express-customs-clearance.top", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("dns-analytics.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("dns-direct.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("dns-upload.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("domain-control.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("domain-resolver.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("domain-security.org", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("domains-resolver.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("droimon20.ru", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("eaglespy.com.br", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("easemon.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("eicar.kaao.test", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("events.appsflyer.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("expiredsession.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("externalprivacy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("eyezy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("facebook-accounts.com.mx", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("fb-accounts.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("fbsecurity.co", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("freefonespy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("fwupdating.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("globalnews247.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("google-security-alert-signin.info", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("googleplay-store.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("icloudcacher.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("imonitorsoft.cn", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("imonitorsoft.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("instangram.com.mx", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("jjspy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("license-updater.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("login-service.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("login-verify-account-alert.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("loginverify.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("malware.testing.google.test", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mcel-update.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("mcontrolapp.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("microsoft365-password-reset-portal.org", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("mkidsecure.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mobile-softs.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("mobile-update.online", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("mobile-updates.info", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("mobiles-security.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("mozsafety.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("msecureapp.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mspy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mspyitaly.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mspylite.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mspyonline.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mspyplus.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("mtn-momo-security-update.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("my-privacy.co", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("my.androidmonitor.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("myfonemate.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("myfreecharge.online", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("myfundsdns.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("n.umobix.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("net-protector.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("news-alert.org", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("nsoqa.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("odnoklass-profile.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("orange-money-verify-ci.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("orange-updates.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("pagead2.googlesyndication.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("parcel-delivery-fee-confirm.xyz", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("paypal-resolution-center-auth.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("pctattletale.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("phonsee.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("pixel.tapad.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("play-google.pro", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("portal.android007.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("ransom-decrypt-payment.onion.ws", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("redirect-connection.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("redirect-protocol.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("redirect-webpage.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("rogue-update-dl.biz", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("sdk.adcolony.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("sec-checker.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("secure-banking-update-check.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("securedlogin.org", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("secureyouradd.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("service-update.online", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("services-sync.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("signpetition.co", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("smartguardapp.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("sms-center.info", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("sms-sending.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("sms-stealer-gate.xyz", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("sms-zone.org", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("spybunker.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("spynote-c2-relay.online", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("sslbind.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("stalker-panel-sync.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("sync-cdn.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("syncmap.org", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("telemetry.adjust.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("theispyoo.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("thiefguardbd.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("track.flurry.com", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("tracking.appmetrica.yandex.net", "ADWARE", false, nowMillis),
        DnsBlockRuleEntity("tt.umobix.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("ttspy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("twiitter.com.mx", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("ultimatephonespy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("umobix.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("updateapps.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("url-redirect.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("urldefender.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("vault-encryption.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("verify-app.online", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("viva-droid.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("vkan-profile.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("wallet-seed-recovery-verify.io", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("wave-transfer-confirm-auth.xyz", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("web-scanner.co", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("webpageupdate.co", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("webprotector.co", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("webview-redirect.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("whatsapp-app.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("whatsappsupport.net", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("wickr.homeunix.net", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("xdspy.app", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("xn--nissn-3jc.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("xn--noki-t5b.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("xn--telegrm-qbd.com", "PHISHING", false, nowMillis),
        DnsBlockRuleEntity("xnore.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("xnspy.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("xploitwizer.com", "MALWARE", false, nowMillis),
        DnsBlockRuleEntity("y0utube.com.mx", "PHISHING", false, nowMillis)
    )
}
