package com.kaao.security.domain.usecase

import com.kaao.security.core.util.ByteFormatters
import com.kaao.security.domain.model.AegisVpnState
import com.kaao.security.domain.model.HealthScoreReport
import com.kaao.security.domain.model.HyperOsDeviceStatus
import com.kaao.security.domain.model.PrivacyAuditFinding
import com.kaao.security.domain.model.QuarantineItem
import com.kaao.security.domain.model.StalkerwareFinding
import com.kaao.security.domain.model.ThreatFinding
import com.kaao.security.domain.model.WifiAuditReport
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Generates an accurate, transparent, zero-fabrication security audit report
 * from live on-device findings and telemetry.
 */
@Singleton
class SecurityReportGenerator @Inject constructor() {

    fun buildTextReport(
        healthReport: HealthScoreReport,
        threats: List<ThreatFinding>,
        stalkerware: List<StalkerwareFinding>,
        privacyFindings: List<PrivacyAuditFinding>,
        quarantineItems: List<QuarantineItem>,
        wifiAudit: WifiAuditReport,
        vpnState: AegisVpnState,
        deviceStatus: HyperOsDeviceStatus,
        definitionVersion: Long,
        reclaimableBytes: Long
    ): String {
        val sb = StringBuilder()
        sb.appendLine("========================================")
        sb.appendLine("KAAO MOBILE SECURITY AUDIT REPORT")
        sb.appendLine("========================================")
        sb.appendLine("Generated: ${ByteFormatters.formatTimestamp(healthReport.computedAtMillis)}")
        sb.appendLine("Device: ${deviceStatus.deviceModel} (${deviceStatus.osVersionLabel}, API ${deviceStatus.androidApiLevel})")
        sb.appendLine("Definitions: ECDSA-P256 v$definitionVersion")
        sb.appendLine()
        sb.appendLine("OVERALL SECURITY SCORE: ${healthReport.totalScore}/100 (${healthReport.gradeLabel})")
        healthReport.components.forEach { comp ->
            sb.appendLine(" - ${comp.title}: ${comp.earnedPoints}/${comp.maxPoints} pts — ${comp.statusDetail}")
        }
        sb.appendLine()
        sb.appendLine("[1] ANTIVIRUS & STATIC APK HEURISTICS (${threats.size} active finding(s))")
        if (threats.isEmpty()) {
            sb.appendLine(" - Clean: No active malware, ransomware, trojan, or suspicious APK detections.")
        } else {
            threats.forEach { t ->
                sb.appendLine(" - [${t.severity.label}] ${t.title} (${t.family}, ${t.riskScore}/100)")
                sb.appendLine("   Source: ${t.source.label} | SHA-256: ${t.sha256.take(16)}...")
                t.reasons.forEach { r -> sb.appendLine("   * $r") }
            }
        }
        sb.appendLine()
        sb.appendLine("[2] AES-256-GCM QUARANTINE VAULT (${quarantineItems.size} item(s))")
        if (quarantineItems.isEmpty()) {
            sb.appendLine(" - Empty")
        } else {
            quarantineItems.forEach { q ->
                sb.appendLine(" - [${q.itemType.name}] ${q.title} (${q.family}, ${ByteFormatters.formatBytes(q.sizeBytes)})")
            }
        }
        sb.appendLine()
        sb.appendLine("[3] STALKERWARE & PRIVILEGE AUDIT (${stalkerware.size} elevated app(s))")
        if (stalkerware.isEmpty()) {
            sb.appendLine(" - Clean: No third-party Device Admin / Accessibility / Notification Listener / Usage risks.")
        } else {
            stalkerware.forEach { s ->
                sb.appendLine(" - [${s.severity.label}] ${s.appName} (${s.packageName}) — ${s.riskScore}/100")
                sb.appendLine("   Source: ${s.installerSource} | Privileges: ${s.privileges.joinToString { it.label }}")
            }
        }
        sb.appendLine()
        sb.appendLine("[4] PRIVACY PERMISSION AUDIT (${privacyFindings.size} multi-permission app(s))")
        privacyFindings.take(10).forEach { p ->
            sb.appendLine(" - ${p.appName}: ${p.permissions.joinToString { it.label }} (${p.riskScore}/100)")
        }
        sb.appendLine()
        sb.appendLine("[5] WEB SHIELD & WI-FI POSTURE")
        sb.appendLine(" - Aegis VPN Mode: ${vpnState.mode.label} (${vpnState.queriesBlocked} blocked / ${vpnState.queriesProcessed} processed)")
        sb.appendLine(" - Wi-Fi: ${wifiAudit.ssid} | Protocol: ${wifiAudit.protocol.label} | Score: ${wifiAudit.safetyScore}/100")
        wifiAudit.advisories.forEach { adv -> sb.appendLine("   * $adv") }
        sb.appendLine()
        sb.appendLine("[6] STORAGE HYGIENE & DEVICE SURVIVAL")
        sb.appendLine(" - Reclaimable Junk/Duplicates: ${ByteFormatters.formatBytes(reclaimableBytes)}")
        sb.appendLine(" - Battery Optimization Exempt: ${if (deviceStatus.isIgnoringBatteryOptimizations) "Yes" else "No (Recommended for HyperOS/Background Shield)"}")
        sb.appendLine("========================================")
        return sb.toString()
    }
}
