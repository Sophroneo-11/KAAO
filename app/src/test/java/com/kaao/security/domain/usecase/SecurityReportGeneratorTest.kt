package com.kaao.security.domain.usecase

import com.kaao.security.domain.model.AegisVpnMode
import com.kaao.security.domain.model.AegisVpnState
import com.kaao.security.domain.model.HealthScoreComponent
import com.kaao.security.domain.model.HealthScoreReport
import com.kaao.security.domain.model.HyperOsDeviceStatus
import com.kaao.security.domain.model.PrivacyAuditFinding
import com.kaao.security.domain.model.PrivacyPermissionType
import com.kaao.security.domain.model.QuarantineItem
import com.kaao.security.domain.model.QuarantineItemType
import com.kaao.security.domain.model.StalkerwareFinding
import com.kaao.security.domain.model.StalkerwarePrivilege
import com.kaao.security.domain.model.ThreatFinding
import com.kaao.security.domain.model.ThreatSeverity
import com.kaao.security.domain.model.ThreatSource
import com.kaao.security.domain.model.WifiAuditReport
import com.kaao.security.domain.model.WifiSecurityProtocol
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityReportGeneratorTest {

    private val generator = SecurityReportGenerator()

    @Test
    fun reportReflectsLiveFindingsQuarantineDeviceAndScoreAccurately() {
        val report = HealthScoreReport(
            totalScore = 64,
            gradeLabel = "Moderate Risk",
            severity = ThreatSeverity.MEDIUM,
            components = listOf(
                HealthScoreComponent(
                    id = "av",
                    title = "App & APK Malware Surface",
                    earnedPoints = 15,
                    maxPoints = 35,
                    statusDetail = "1 threat active",
                    severity = ThreatSeverity.HIGH
                )
            ),
            computedAtMillis = 1_766_100_000_000L
        )
        val threats = listOf(
            ThreatFinding(
                id = "t1",
                title = "FakeBank.apk",
                packageName = null,
                filePath = "/storage/emulated/0/Download/FakeBank.apk",
                sha256 = "abcdef1234567890abcdef1234567890",
                family = "Heuristic.Android.BankerTrojan",
                severity = ThreatSeverity.CRITICAL,
                riskScore = 92,
                source = ThreatSource.DOWNLOADS_OBSERVER,
                reasons = listOf("Overlay + Accessibility combination"),
                detectedAtMillis = 1_766_100_000_000L
            )
        )
        val quarantine = listOf(
            QuarantineItem(
                id = "q1",
                itemType = QuarantineItemType.FILE,
                title = "eicar.com",
                packageName = null,
                originalPath = "/storage/emulated/0/Download/eicar.com",
                sha256 = "275a021bbfb6489e54d471899f7db9d1",
                family = "EICAR-Test-File",
                severity = ThreatSeverity.CRITICAL,
                sizeBytes = 68L,
                reasonSummary = "Known EICAR signature",
                quarantinedAtMillis = 1_766_099_000_000L
            )
        )
        val stalkerware = listOf(
            StalkerwareFinding(
                packageName = "com.hidden.tracker",
                appName = "SilentSvc",
                privileges = listOf(StalkerwarePrivilege.ACCESSIBILITY_SERVICE),
                riskScore = 70,
                severity = ThreatSeverity.HIGH,
                installerSource = "Sideloaded",
                hasLauncherIcon = false,
                advisory = "Hidden launcher icon with Accessibility"
            )
        )
        val privacy = listOf(
            PrivacyAuditFinding(
                packageName = "com.chat.mirror",
                appName = "MirrorChat",
                permissions = listOf(PrivacyPermissionType.MICROPHONE, PrivacyPermissionType.BACKGROUND_LOCATION),
                riskScore = 45,
                severity = ThreatSeverity.MEDIUM,
                installerSource = "Sideloaded"
            )
        )
        val wifi = WifiAuditReport(
            isConnectedToWifi = true,
            ssid = "Home5G",
            protocol = WifiSecurityProtocol.WPA3,
            safetyScore = 100
        )
        val vpn = AegisVpnState(
            mode = AegisVpnMode.DNS_SHIELD,
            queriesProcessed = 120,
            queriesBlocked = 14
        )
        val device = HyperOsDeviceStatus(
            isXiaomiDevice = true,
            isHyperOs = true,
            osVersionLabel = "HyperOS 3.0",
            deviceModel = "Xiaomi Redmi Note 14 4G",
            androidApiLevel = 36,
            isIgnoringBatteryOptimizations = true
        )

        val text = generator.buildTextReport(
            healthReport = report,
            threats = threats,
            stalkerware = stalkerware,
            privacyFindings = privacy,
            quarantineItems = quarantine,
            wifiAudit = wifi,
            vpnState = vpn,
            deviceStatus = device,
            definitionVersion = 2026121901L,
            reclaimableBytes = 512L * 1024L
        )

        assertTrue(text.contains("Xiaomi Redmi Note 14 4G"))
        assertTrue(text.contains("HyperOS 3.0, API 36"))
        assertTrue(text.contains("OVERALL SECURITY SCORE: 64/100"))
        assertTrue(text.contains("FakeBank.apk"))
        assertTrue(text.contains("eicar.com"))
        assertTrue(text.contains("SilentSvc"))
        assertTrue(text.contains("MirrorChat"))
        assertTrue(text.contains("14 blocked / 120 processed"))
        assertTrue(text.contains("Battery Optimization Exempt: Yes"))
    }
}
