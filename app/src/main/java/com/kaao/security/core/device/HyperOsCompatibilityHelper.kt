package com.kaao.security.core.device

import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import com.kaao.security.domain.model.HyperOsDeviceStatus
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Xiaomi / Redmi Note 14 4G / HyperOS 3.0 / Android 15–16 compatibility & battery-survival helper.
 * Detects HyperOS / MIUI safely, evaluates battery optimization exemption status, and constructs
 * safe system Settings Intents with verified fallbacks so background VPN & Real-Time Shield stay alive.
 */
@Singleton
class HyperOsCompatibilityHelper @Inject constructor(
    @ApplicationContext private val context: Context
) {
    fun inspectDeviceStatus(): HyperOsDeviceStatus {
        val manufacturer = Build.MANUFACTURER.orEmpty()
        val brand = Build.BRAND.orEmpty()
        val isXiaomi = manufacturer.equals("Xiaomi", ignoreCase = true) ||
            brand.equals("Xiaomi", ignoreCase = true) ||
            brand.equals("Redmi", ignoreCase = true) ||
            brand.equals("POCO", ignoreCase = true)

        val hyperOsProp = readSystemProperty("ro.mi.os.version.name")
        val miuiProp = readSystemProperty("ro.miui.ui.version.name")
        val isHyperOs = hyperOsProp.isNotBlank() || (isXiaomi && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)

        val osLabel = when {
            hyperOsProp.isNotBlank() -> "HyperOS $hyperOsProp"
            miuiProp.isNotBlank() && isHyperOs -> "HyperOS ($miuiProp)"
            miuiProp.isNotBlank() -> "MIUI $miuiProp"
            else -> "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
        }

        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val ignoringBatteryOpt = runCatching {
            pm?.isIgnoringBatteryOptimizations(context.packageName) == true
        }.getOrDefault(false)

        return HyperOsDeviceStatus(
            isXiaomiDevice = isXiaomi,
            isHyperOs = isHyperOs,
            osVersionLabel = osLabel,
            deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
            androidApiLevel = Build.VERSION.SDK_INT,
            isIgnoringBatteryOptimizations = ignoringBatteryOpt,
            is16KbPageCompatibleConfig = true
        )
    }

    @SuppressLint("BatteryLife")
    fun buildBatteryOptimizationIntent(): Intent {
        val requestIntent = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}")
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

        return if (context.packageManager.resolveActivity(requestIntent, 0) != null) {
            requestIntent
        } else {
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    fun buildHyperOsAutostartIntent(): Intent {
        val candidates = listOf(
            Intent().apply {
                component = ComponentName(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.autostart.AutoStartManagementActivity"
                )
            },
            Intent("miui.intent.action.OP_AUTO_START").apply {
                addCategory(Intent.CATEGORY_DEFAULT)
            },
            Intent().apply {
                component = ComponentName(
                    "com.miui.securitycenter",
                    "com.miui.powercenter.PowerSettings"
                )
            }
        )
        for (candidate in candidates) {
            candidate.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (context.packageManager.resolveActivity(candidate, 0) != null) {
                return candidate
            }
        }
        return Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${context.packageName}")
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    @SuppressLint("PrivateApi")
    private fun readSystemProperty(key: String): String {
        return runCatching {
            val clazz = Class.forName("android.os.SystemProperties")
            val getMethod = clazz.getMethod("get", String::class.java, String::class.java)
            (getMethod.invoke(null, key, "") as? String).orEmpty().trim()
        }.getOrDefault("")
    }
}
