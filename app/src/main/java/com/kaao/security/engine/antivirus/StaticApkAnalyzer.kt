package com.kaao.security.engine.antivirus

import com.kaao.security.core.crypto.HashUtils
import com.kaao.security.domain.model.ThreatSeverity
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.math.ln

enum class AppProvenance {
    TRUSTED_STORE,
    SIDELOADED,
    UNKNOWN
}

data class StaticApkAnalysisResult(
    val sha256: String,
    val riskScore: Int,
    val severity: ThreatSeverity,
    val detectedFamily: String,
    val reasons: List<String>,
    val manifestPermissions: Set<String>,
    val dexCount: Int,
    val hiddenAssetCount: Int
)

/**
 * Static APK Manifest, DEX, Native ELF, and Hidden-Asset Heuristic Analyzer.
 * Detects Malware, Ransomware, Spyware, Stalkerware, Banking Trojans, Adware & Phishing APKs
 * while calibrating risk using store/certificate provenance to minimize false positives.
 */
@Singleton
class StaticApkAnalyzer @Inject constructor() {

    fun analyzeApk(
        apkFile: File,
        splitApkFiles: List<File> = emptyList(),
        provenance: AppProvenance = AppProvenance.UNKNOWN,
        isDebugSigned: Boolean = false,
        hasLauncherIcon: Boolean = true
    ): StaticApkAnalysisResult? {
        if (!apkFile.exists() || !apkFile.isFile || !apkFile.canRead()) return null
        val sha256 = HashUtils.sha256FileHex(apkFile) ?: return null

        var riskScore = 0
        val reasons = mutableListOf<String>()
        val foundPermissions = mutableSetOf<String>()
        var dexCount = 0
        var hiddenAssetCount = 0
        var hasDynamicLoader = false
        var hasSmsAbuseApi = false
        var hasRootExecApi = false
        var hasAccessibilityActionApi = false
        var hasKeyloggerPattern = false
        var hasScreenCaptureApi = false
        var hasRansomLockApi = false
        var hasBulkCryptoPattern = false
        var hasJsBridge = false
        var hasTelegramExfil = false
        var hasRawIpC2 = false
        var hasAntiDebugOrEmulator = false
        var hasHighEntropyDex = false
        var nativeLibCount = 0

        val filesToInspect = buildList {
            add(apkFile)
            splitApkFiles.filter { it.exists() && it.isFile && it.canRead() }.forEach { add(it) }
        }

        for (archive in filesToInspect) {
            runCatching {
                ZipInputStream(FileInputStream(archive).buffered()).use { zis ->
                    var entry: ZipEntry? = zis.nextEntry
                    var entriesScanned = 0
                    while (entry != null && entriesScanned < MAX_ZIP_ENTRIES) {
                        entriesScanned++
                        val name = entry.name
                        if (!entry.isDirectory) {
                            when {
                                name == "AndroidManifest.xml" -> {
                                    val manifestBytes = readCapped(zis, MAX_MANIFEST_BYTES)
                                    val strings = BinaryAxmlScanner.extractStrings(manifestBytes)
                                    strings.filterTo(foundPermissions) {
                                        it.startsWith("android.permission.") ||
                                            it == "android.permission.BIND_ACCESSIBILITY_SERVICE" ||
                                            it == "android.permission.BIND_DEVICE_ADMIN" ||
                                            it == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
                                    }
                                }

                                name.matches(DEX_ENTRY_REGEX) -> {
                                    dexCount++
                                    val dexBytes = readCapped(zis, MAX_DEX_SCAN_BYTES)
                                    if (dexBytes.size >= 8 && !hasValidDexMagic(dexBytes)) {
                                        riskScore += 22
                                        reasons.add("Malformed or obfuscated DEX header in $name")
                                    }
                                    val entropy = shannonEntropy(dexBytes)
                                    if (dexBytes.size >= 16_384 && entropy >= 7.65) {
                                        hasHighEntropyDex = true
                                    }
                                    val dexAscii = String(dexBytes, Charsets.ISO_8859_1)

                                    if (dexAscii.contains("DexClassLoader") ||
                                        dexAscii.contains("InMemoryDexClassLoader") ||
                                        dexAscii.contains("DelegateLastClassLoader")
                                    ) {
                                        hasDynamicLoader = true
                                    }
                                    if (dexAscii.contains("SmsManager") &&
                                        (dexAscii.contains("sendTextMessage") || dexAscii.contains("sendMultipartTextMessage"))
                                    ) {
                                        hasSmsAbuseApi = true
                                    }
                                    if (dexAscii.contains("Runtime;->exec") ||
                                        dexAscii.contains("/system/bin/su") ||
                                        dexAscii.contains("/system/xbin/su")
                                    ) {
                                        hasRootExecApi = true
                                    }
                                    if (dexAscii.contains("performGlobalAction") &&
                                        dexAscii.contains("AccessibilityNodeInfo")
                                    ) {
                                        hasAccessibilityActionApi = true
                                    }
                                    if (dexAscii.contains("TYPE_VIEW_TEXT_CHANGED") &&
                                        dexAscii.contains("AccessibilityEvent")
                                    ) {
                                        hasKeyloggerPattern = true
                                    }
                                    if (dexAscii.contains("MediaProjectionManager") &&
                                        dexAscii.contains("createVirtualDisplay")
                                    ) {
                                        hasScreenCaptureApi = true
                                    }
                                    if (dexAscii.contains("DevicePolicyManager") &&
                                        (dexAscii.contains("resetPassword") || dexAscii.contains("lockNow"))
                                    ) {
                                        hasRansomLockApi = true
                                    }
                                    if (dexAscii.contains("javax/crypto/Cipher") &&
                                        (dexAscii.contains(".locked") || dexAscii.contains(".encrypted") || dexAscii.contains("AES/")) &&
                                        dexAscii.contains("listFiles")
                                    ) {
                                        hasBulkCryptoPattern = true
                                    }
                                    if (dexAscii.contains("addJavascriptInterface") &&
                                        dexAscii.contains("setJavaScriptEnabled")
                                    ) {
                                        hasJsBridge = true
                                    }
                                    if (dexAscii.contains("api.telegram.org/bot")) {
                                        hasTelegramExfil = true
                                    }
                                    if (RAW_IP_URL_REGEX.containsMatchIn(dexAscii)) {
                                        hasRawIpC2 = true
                                    }
                                    if (dexAscii.contains("TracerPid") ||
                                        dexAscii.contains("ro.kernel.qemu") ||
                                        dexAscii.contains("generic_x86")
                                    ) {
                                        hasAntiDebugOrEmulator = true
                                    }
                                }

                                name.startsWith("lib/") && name.endsWith(".so") -> {
                                    nativeLibCount++
                                    if (nativeLibCount <= 20) {
                                        val soHeader = readCapped(zis, 128 * 1024)
                                        if (soHeader.size >= 4 && !hasElfMagic(soHeader)) {
                                            riskScore += 18
                                            reasons.add("Non-ELF native library masquerading in $name")
                                        } else {
                                            val soAscii = String(soHeader, Charsets.ISO_8859_1)
                                            if (soAscii.contains("ptrace") &&
                                                (soAscii.contains("/system/bin/su") || soAscii.contains("frida"))
                                            ) {
                                                hasAntiDebugOrEmulator = true
                                            }
                                        }
                                    }
                                }

                                name.startsWith("assets/") || name.startsWith("res/raw/") -> {
                                    val lower = name.lowercase()
                                    val header = readCapped(zis, 16)
                                    val isExplicitHiddenCode = lower.endsWith(".apk") ||
                                        lower.endsWith(".dex") ||
                                        lower.endsWith(".jar")
                                    val isMasqueradingMedia = (lower.endsWith(".png") ||
                                        lower.endsWith(".jpg") ||
                                        lower.endsWith(".jpeg") ||
                                        lower.endsWith(".mp3") ||
                                        lower.endsWith(".ogg") ||
                                        lower.endsWith(".dat") ||
                                        lower.endsWith(".bin") ||
                                        lower.endsWith(".ttf")) &&
                                        (hasValidDexMagic(header) || hasElfMagic(header) || hasZipMagic(header))

                                    if (isExplicitHiddenCode) {
                                        hiddenAssetCount++
                                        riskScore += 28
                                        reasons.add("Embedded executable payload in asset: $name")
                                    } else if (isMasqueradingMedia) {
                                        hiddenAssetCount++
                                        riskScore += 36
                                        reasons.add("Hidden DEX/ELF/APK binary masquerading as media/data: $name")
                                    }
                                }
                            }
                        }
                        zis.closeEntry()
                        entry = zis.nextEntry
                    }
                }
            }
        }

        // Manifest permission surface
        val hasAccessibility = foundPermissions.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")
        val hasDeviceAdmin = foundPermissions.contains("android.permission.BIND_DEVICE_ADMIN")
        val hasOverlay = foundPermissions.contains("android.permission.SYSTEM_ALERT_WINDOW")
        val hasSms = foundPermissions.contains("android.permission.READ_SMS") ||
            foundPermissions.contains("android.permission.RECEIVE_SMS") ||
            foundPermissions.contains("android.permission.SEND_SMS")
        val hasCallLog = foundPermissions.contains("android.permission.READ_CALL_LOG")
        val hasInstallPkgs = foundPermissions.contains("android.permission.REQUEST_INSTALL_PACKAGES")
        val hasBoot = foundPermissions.contains("android.permission.RECEIVE_BOOT_COMPLETED")
        val hasMicAndLocation = foundPermissions.contains("android.permission.RECORD_AUDIO") &&
            (foundPermissions.contains("android.permission.ACCESS_FINE_LOCATION") ||
                foundPermissions.contains("android.permission.ACCESS_BACKGROUND_LOCATION"))

        // 1. Banking Trojan / Overlay / Keylogger combinations
        if (hasAccessibility && hasOverlay) {
            riskScore += 30
            reasons.add("Overlay + Accessibility combination (banking/clickjacking vector)")
        }
        if (hasAccessibility && hasSms) {
            riskScore += 30
            reasons.add("Accessibility combined with SMS access (2FA interception pattern)")
        }
        if (hasKeyloggerPattern && hasAccessibility) {
            riskScore += 26
            reasons.add("DEX monitors AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED (keylogger pattern)")
        }
        if (hasAccessibilityActionApi && hasOverlay) {
            riskScore += 18
            reasons.add("Automated Accessibility gesture injection paired with overlay permission")
        }

        // 2. Ransomware combinations
        if (hasRansomLockApi && hasDeviceAdmin) {
            riskScore += 36
            reasons.add("Ransomware lock pattern: DevicePolicyManager lock/resetPassword with Device Admin")
        }
        if (hasBulkCryptoPattern && (hasOverlay || hasDeviceAdmin || hasBoot)) {
            riskScore += 34
            reasons.add("File-encrypting ransomware pattern: AES/Cipher + bulk directory traversal")
        }

        // 3. Dropper & Hidden-Payload combinations
        if (hasInstallPkgs && hasSms) {
            riskScore += 24
            reasons.add("Silent dropper pattern: APK install permission combined with SMS access")
        }
        if (hasDynamicLoader && (hiddenAssetCount > 0 || hasInstallPkgs || hasAccessibility)) {
            riskScore += 24
            reasons.add("Dynamic DEX loading paired with elevated privileges or hidden payload")
        }
        if (hasSmsAbuseApi && hasSms) {
            riskScore += 22
            reasons.add("DEX invokes SmsManager.sendTextMessage with SMS permission")
        }

        // 4. Spyware & Stalkerware combinations
        if (hasDeviceAdmin && hasBoot && hasSms) {
            riskScore += 28
            reasons.add("Persistent surveillance pattern: Device Admin + Boot + SMS")
        }
        if (hasMicAndLocation && hasBoot && (hasAccessibility || !hasLauncherIcon)) {
            riskScore += 28
            reasons.add("Stalkerware profile: Microphone + GPS + Boot persistence" +
                if (!hasLauncherIcon) " + hidden launcher icon" else "")
        }
        if (hasScreenCaptureApi && (hasAccessibility || hasBoot || hasOverlay)) {
            riskScore += 24
            reasons.add("MediaProjection screen-capture combined with background/overlay privileges")
        }
        if (hasCallLog && hasSms && hasMicAndLocation && provenance == AppProvenance.SIDELOADED) {
            riskScore += 20
            reasons.add("Broad personal telemetry permissions (SMS + Call Log + Mic + GPS) in sideloaded APK")
        }

        // 5. Exfiltration, C2 & Phishing WebView patterns
        if (hasTelegramExfil) {
            riskScore += 30
            reasons.add("Hardcoded Telegram Bot API exfiltration endpoint in DEX bytecode")
        }
        if (hasRawIpC2 && (hasSms || hasDynamicLoader || hasAccessibility || hasTelegramExfil)) {
            riskScore += 22
            reasons.add("Hardcoded raw IPv4 C2 endpoint paired with sensitive/dynamic capabilities")
        }
        if (hasJsBridge && hasSms && provenance != AppProvenance.TRUSTED_STORE) {
            riskScore += 18
            reasons.add("WebView JS bridge combined with SMS access (phishing/credential theft vector)")
        }
        if (hasRootExecApi && (hasDynamicLoader || hasAccessibility)) {
            riskScore += 18
            reasons.add("Shell/su execution markers detected in DEX bytecode")
        }
        if (hasAntiDebugOrEmulator && (hasDynamicLoader || hiddenAssetCount > 0 || hasTelegramExfil)) {
            riskScore += 16
            reasons.add("Anti-analysis/anti-emulator evasion checks alongside suspicious payload behavior")
        }
        if (hasHighEntropyDex && provenance != AppProvenance.TRUSTED_STORE) {
            riskScore += 14
            reasons.add("High Shannon entropy DEX detected (possible packer or encrypted payload)")
        }

        // 6. Signer provenance & false-positive calibration
        if (isDebugSigned) {
            riskScore += 25
            reasons.add("Signed with Android debug/test certificate (not valid for legitimate production apps)")
        }
        if (!hasLauncherIcon && provenance == AppProvenance.SIDELOADED && riskScore >= 20) {
            riskScore += 15
            reasons.add("Sideloaded APK hides its launcher icon")
        }

        // False-positive mitigation for legitimate apps installed via verified app stores
        // (e.g. password managers, screen readers, enterprise tools) unless critical malware markers exist.
        if (provenance == AppProvenance.TRUSTED_STORE &&
            hiddenAssetCount == 0 &&
            !hasTelegramExfil &&
            !hasRansomLockApi &&
            !hasBulkCryptoPattern &&
            !isDebugSigned
        ) {
            riskScore = (riskScore * 0.65).toInt()
        }

        val clampedScore = riskScore.coerceIn(0, 100)
        val severity = when {
            clampedScore >= 75 -> ThreatSeverity.CRITICAL
            clampedScore >= 55 -> ThreatSeverity.HIGH
            clampedScore >= 38 -> ThreatSeverity.MEDIUM
            clampedScore >= 20 -> ThreatSeverity.LOW
            else -> ThreatSeverity.SAFE
        }

        val family = when {
            hasRansomLockApi || hasBulkCryptoPattern -> "Heuristic.Android.Ransomware"
            hiddenAssetCount > 0 && hasDynamicLoader -> "Heuristic.Android.Dropper"
            hasTelegramExfil -> "Heuristic.Android.SpywareExfil"
            hasAccessibility && (hasOverlay || hasKeyloggerPattern) -> "Heuristic.Android.BankerTrojan"
            hasAccessibility && hasSms -> "Heuristic.Android.SpywareSMS"
            hasScreenCaptureApi && (hasAccessibility || hasOverlay) -> "Heuristic.Android.ScreenSpy"
            hasDeviceAdmin && hasBoot -> "Heuristic.Android.Stalkerware"
            clampedScore >= 38 -> "Heuristic.Android.Suspicious"
            else -> "Clean"
        }

        return StaticApkAnalysisResult(
            sha256 = sha256,
            riskScore = clampedScore,
            severity = severity,
            detectedFamily = family,
            reasons = reasons,
            manifestPermissions = foundPermissions,
            dexCount = dexCount,
            hiddenAssetCount = hiddenAssetCount
        )
    }

    internal fun shannonEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in bytes) {
            counts[b.toInt() and 0xFF]++
        }
        val total = bytes.size.toDouble()
        var entropy = 0.0
        for (count in counts) {
            if (count > 0) {
                val p = count / total
                entropy -= p * (ln(p) / LN2)
            }
        }
        return entropy
    }

    private fun readCapped(input: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var remaining = maxBytes
        while (remaining > 0) {
            val read = input.read(buf, 0, minOf(buf.size, remaining))
            if (read <= 0) break
            out.write(buf, 0, read)
            remaining -= read
        }
        return out.toByteArray()
    }

    private fun hasValidDexMagic(bytes: ByteArray): Boolean =
        bytes.size >= 8 &&
            bytes[0] == 0x64.toByte() &&
            bytes[1] == 0x65.toByte() &&
            bytes[2] == 0x78.toByte() &&
            bytes[3] == 0x0A.toByte()

    private fun hasElfMagic(bytes: ByteArray): Boolean =
        bytes.size >= 4 &&
            bytes[0] == 0x7F.toByte() &&
            bytes[1] == 0x45.toByte() &&
            bytes[2] == 0x4C.toByte() &&
            bytes[3] == 0x46.toByte()

    private fun hasZipMagic(bytes: ByteArray): Boolean =
        bytes.size >= 4 &&
            bytes[0] == 0x50.toByte() &&
            bytes[1] == 0x4B.toByte() &&
            bytes[2] == 0x03.toByte() &&
            bytes[3] == 0x04.toByte()

    companion object {
        private val DEX_ENTRY_REGEX = Regex("^classes\\d*\\.dex$")
        private val RAW_IP_URL_REGEX = Regex(
            "https?://(?!127\\.0\\.0\\.1|10\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.)(?:\\d{1,3}\\.){3}\\d{1,3}[:/]"
        )
        private const val MAX_ZIP_ENTRIES = 1800
        private const val MAX_MANIFEST_BYTES = 512 * 1024
        private const val MAX_DEX_SCAN_BYTES = 3 * 1024 * 1024
        private const val LN2 = 0.6931471805599453
    }
}
