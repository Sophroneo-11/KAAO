package com.kaao.security.engine.antivirus

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import androidx.core.content.ContextCompat
import com.kaao.security.domain.model.PrivacyAuditFinding
import com.kaao.security.domain.model.PrivacyPermissionType
import com.kaao.security.domain.model.StalkerwareFinding
import com.kaao.security.domain.model.StalkerwarePrivilege
import com.kaao.security.domain.model.ThreatSeverity
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Active Stalkerware & Privacy Privilege Auditor.
 * - Audits live Device Admins, Accessibility Services, Notification Listeners, and Usage Access holders.
 * - Audits granted sensitive privacy permissions (Camera, Mic, Background GPS, SMS, Call Log, Contacts, Overlay).
 * - Recognizes Xiaomi GetApps & HyperOS Package Installer to prevent false positives on Redmi/Xiaomi devices.
 */
@Singleton
class StalkerwarePrivilegeAuditor @Inject constructor(
    @ApplicationContext private val context: Context
) {
    suspend fun auditActivePrivileges(
        whitelistedPackages: Set<String> = emptySet()
    ): List<StalkerwareFinding> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName

        val privilegeMap = LinkedHashMap<String, MutableSet<StalkerwarePrivilege>>()

        // 1. Active Device Administrators
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        runCatching { dpm?.activeAdmins.orEmpty() }.getOrDefault(emptyList()).forEach { admin ->
            privilegeMap.getOrPut(admin.packageName) { LinkedHashSet() }
                .add(StalkerwarePrivilege.DEVICE_ADMIN)
        }

        // 2. Active Accessibility Services
        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
        runCatching {
            am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).orEmpty()
        }.getOrDefault(emptyList()).forEach { info ->
            val pkg = info.resolveInfo?.serviceInfo?.packageName
            if (!pkg.isNullOrBlank()) {
                privilegeMap.getOrPut(pkg) { LinkedHashSet() }
                    .add(StalkerwarePrivilege.ACCESSIBILITY_SERVICE)
            }
        }
        parseSecureComponentPackages(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).forEach { pkg ->
            privilegeMap.getOrPut(pkg) { LinkedHashSet() }
                .add(StalkerwarePrivilege.ACCESSIBILITY_SERVICE)
        }

        // 3. Enabled Notification Listeners
        parseSecureComponentPackages("enabled_notification_listeners").forEach { pkg ->
            privilegeMap.getOrPut(pkg) { LinkedHashSet() }
                .add(StalkerwarePrivilege.NOTIFICATION_LISTENER)
        }

        // 4. Apps granted Usage Access
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
        val installedApps = runCatching {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        }.getOrDefault(emptyList())

        if (appOps != null) {
            for (app in installedApps) {
                if (isCoreSystemOrOemApp(app) || app.packageName == selfPkg) continue
                val allowed = runCatching {
                    val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        appOps.unsafeCheckOpNoThrow(
                            AppOpsManager.OPSTR_GET_USAGE_STATS,
                            app.uid,
                            app.packageName
                        )
                    } else {
                        @Suppress("DEPRECATION")
                        appOps.checkOpNoThrow(
                            AppOpsManager.OPSTR_GET_USAGE_STATS,
                            app.uid,
                            app.packageName
                        )
                    }
                    mode == AppOpsManager.MODE_ALLOWED
                }.getOrDefault(false)

                if (allowed) {
                    privilegeMap.getOrPut(app.packageName) { LinkedHashSet() }
                        .add(StalkerwarePrivilege.USAGE_ACCESS)
                }
            }
        }

        val findings = mutableListOf<StalkerwareFinding>()
        for ((pkg, privileges) in privilegeMap) {
            if (pkg == selfPkg || pkg in whitelistedPackages) continue
            val appInfo = runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull() ?: continue
            if (isCoreSystemOrOemApp(appInfo)) continue

            val appName = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)
            val installer = resolveInstallerSource(pm, pkg)
            val isSideloaded = installer == SIDELOADED_LABEL
            val hasLauncherIcon = pm.getLaunchIntentForPackage(pkg) != null

            var score = privileges.sumOf { it.riskPoints }
            if (isSideloaded) score += 20
            if (!hasLauncherIcon) score += 20
            if (privileges.size >= 2) score += 15
            val clampedScore = score.coerceIn(0, 100)

            val severity = when {
                clampedScore >= 75 -> ThreatSeverity.CRITICAL
                clampedScore >= 55 -> ThreatSeverity.HIGH
                clampedScore >= 30 -> ThreatSeverity.MEDIUM
                else -> ThreatSeverity.LOW
            }

            val advisory = buildString {
                append("Holds ${privileges.joinToString { it.label }}.")
                if (isSideloaded) append(" Installed outside trusted app stores.")
                if (!hasLauncherIcon) append(" Hides its icon from the app launcher.")
            }

            findings.add(
                StalkerwareFinding(
                    packageName = pkg,
                    appName = appName,
                    privileges = privileges.toList(),
                    riskScore = clampedScore,
                    severity = severity,
                    installerSource = installer,
                    hasLauncherIcon = hasLauncherIcon,
                    advisory = advisory
                )
            )
        }

        findings.sortedByDescending { it.riskScore }
    }

    suspend fun auditPrivacyPermissions(
        whitelistedPackages: Set<String> = emptySet(),
        limit: Int = 35
    ): List<PrivacyAuditFinding> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
        val installed = runCatching {
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }.getOrDefault(emptyList())

        val results = mutableListOf<PrivacyAuditFinding>()
        for (pkgInfo in installed) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkg = pkgInfo.packageName
            if (pkg == selfPkg || pkg in whitelistedPackages || isCoreSystemOrOemApp(appInfo)) continue

            val requested = pkgInfo.requestedPermissions ?: continue
            val flags = pkgInfo.requestedPermissionsFlags ?: IntArray(0)
            val grantedPerms = HashSet<String>()
            for (i in requested.indices) {
                val isGranted = i < flags.size &&
                    (flags[i] and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                if (isGranted) grantedPerms.add(requested[i])
            }

            val sensitive = mutableListOf<PrivacyPermissionType>()
            if (Manifest.permission.CAMERA in grantedPerms) sensitive.add(PrivacyPermissionType.CAMERA)
            if (Manifest.permission.RECORD_AUDIO in grantedPerms) sensitive.add(PrivacyPermissionType.MICROPHONE)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                Manifest.permission.ACCESS_BACKGROUND_LOCATION in grantedPerms
            ) {
                sensitive.add(PrivacyPermissionType.BACKGROUND_LOCATION)
            }
            if (Manifest.permission.READ_SMS in grantedPerms || Manifest.permission.SEND_SMS in grantedPerms) {
                sensitive.add(PrivacyPermissionType.SMS)
            }
            if (Manifest.permission.READ_CALL_LOG in grantedPerms) {
                sensitive.add(PrivacyPermissionType.CALL_LOG)
            }
            if (Manifest.permission.READ_CONTACTS in grantedPerms) {
                sensitive.add(PrivacyPermissionType.CONTACTS)
            }
            if (appOps != null && Manifest.permission.SYSTEM_ALERT_WINDOW in requested) {
                val overlayAllowed = runCatching {
                    val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, appInfo.uid, pkg)
                    } else {
                        @Suppress("DEPRECATION")
                        appOps.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, appInfo.uid, pkg)
                    }
                    mode == AppOpsManager.MODE_ALLOWED
                }.getOrDefault(false)
                if (overlayAllowed) sensitive.add(PrivacyPermissionType.OVERLAY)
            }

            if (sensitive.size < 2) continue

            val installer = resolveInstallerSource(pm, pkg)
            val rawScore = sensitive.sumOf { it.riskPoints } +
                if (installer == SIDELOADED_LABEL) 15 else 0
            val score = rawScore.coerceIn(0, 100)
            val severity = when {
                score >= 75 -> ThreatSeverity.HIGH
                score >= 45 -> ThreatSeverity.MEDIUM
                else -> ThreatSeverity.LOW
            }
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)

            results.add(
                PrivacyAuditFinding(
                    packageName = pkg,
                    appName = label,
                    permissions = sensitive,
                    riskScore = score,
                    severity = severity,
                    installerSource = installer
                )
            )
        }

        results.sortedByDescending { it.riskScore }.take(limit)
    }

    private fun parseSecureComponentPackages(settingKey: String): Set<String> {
        val raw = runCatching {
            Settings.Secure.getString(context.contentResolver, settingKey)
        }.getOrNull().orEmpty()
        if (raw.isBlank()) return emptySet()

        return raw.split(':')
            .mapNotNull { token -> ComponentName.unflattenFromString(token)?.packageName }
            .toSet()
    }

    fun resolveInstallerSource(pm: PackageManager, packageName: String): String {
        val installerPkg = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull()

        return when (installerPkg) {
            "com.android.vending" -> "Google Play Store"
            "com.xiaomi.mipicks",
            "com.xiaomi.market" -> "Xiaomi GetApps"
            "com.miui.packageinstaller" -> "HyperOS / MIUI Installer"
            "com.sec.android.app.samsungapps" -> "Samsung Galaxy Store"
            "com.amazon.venezia" -> "Amazon Appstore"
            "org.fdroid.fdroid" -> "F-Droid"
            null, "" -> SIDELOADED_LABEL
            else -> installerPkg
        }
    }

    fun resolveProvenance(pm: PackageManager, packageName: String): AppProvenance {
        val source = resolveInstallerSource(pm, packageName)
        return when (source) {
            "Google Play Store",
            "Xiaomi GetApps",
            "Samsung Galaxy Store",
            "Amazon Appstore",
            "F-Droid" -> AppProvenance.TRUSTED_STORE
            SIDELOADED_LABEL,
            "HyperOS / MIUI Installer" -> AppProvenance.SIDELOADED
            else -> AppProvenance.UNKNOWN
        }
    }

    private fun isCoreSystemOrOemApp(appInfo: ApplicationInfo): Boolean {
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isUpdatedSystem = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        if (isSystem && !isUpdatedSystem) return true
        val pkg = appInfo.packageName
        return pkg.startsWith("com.miui.") || pkg.startsWith("com.xiaomi.") && isSystem
    }

    companion object {
        const val SIDELOADED_LABEL = "Sideloaded / Unknown"
    }
}
