package com.kaao.security.ui.settings

import android.content.Context
import android.content.Intent
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.kaao.security.core.crypto.BundleVerificationResult
import com.kaao.security.core.crypto.KeystorePassphraseManager
import com.kaao.security.core.device.HyperOsCompatibilityHelper
import com.kaao.security.core.locale.LocaleHelper
import com.kaao.security.core.permission.PermissionManager
import com.kaao.security.core.permission.PermissionStatusSnapshot
import com.kaao.security.core.security.BiometricLockManager
import com.kaao.security.data.local.db.WhitelistEntryEntity
import com.kaao.security.data.local.prefs.KaaoPreferencesRepository
import com.kaao.security.data.local.prefs.KaaoSettings
import com.kaao.security.domain.model.AppLanguage
import com.kaao.security.domain.model.AutoScanInterval
import com.kaao.security.domain.model.HyperOsDeviceStatus
import com.kaao.security.engine.antivirus.AntivirusRepository
import com.kaao.security.engine.antivirus.DefinitionFeedRepository
import com.kaao.security.engine.cleaner.SafeDeletionRepository
import com.kaao.security.service.RealtimeMonitorService
import com.kaao.security.worker.DeltaPackageAuditWorker
import com.kaao.security.worker.ScheduledAutoScanWorker
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

data class SettingsUiState(
    val settings: KaaoSettings = KaaoSettings(),
    val isRealtimeRunning: Boolean = false,
    val signatureCount: Int = 0,
    val bloomBitCapacity: Int = 0,
    val keystoreReady: Boolean = false,
    val biometricAvailable: Boolean = false,
    val biometricCapabilityLabel: String = "",
    val cleanerWhitelist: List<WhitelistEntryEntity> = emptyList(),
    val permissions: PermissionStatusSnapshot? = null,
    val deviceStatus: HyperOsDeviceStatus? = null,
    val statusBanner: String? = null
)

@HiltViewModel
class SettingsViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val prefs: KaaoPreferencesRepository,
    private val antivirusRepository: AntivirusRepository,
    private val definitionFeedRepository: DefinitionFeedRepository,
    private val safeDeletionRepository: SafeDeletionRepository,
    private val keystorePassphraseManager: KeystorePassphraseManager,
    private val biometricLockManager: BiometricLockManager,
    private val permissionManager: PermissionManager,
    private val hyperOsCompatibilityHelper: HyperOsCompatibilityHelper
) : ViewModel() {

    private val permsFlow = MutableStateFlow(permissionManager.getSnapshot())
    private val deviceStatusFlow = MutableStateFlow(hyperOsCompatibilityHelper.inspectDeviceStatus())
    private val bannerFlow = MutableStateFlow<String?>(null)

    private val baseFlow = combine(
        prefs.settingsFlow,
        RealtimeMonitorService.isRunning,
        antivirusRepository.signatureCountFlow,
        safeDeletionRepository.cleanerWhitelistFlow,
        deviceStatusFlow
    ) { settings, rtRunning, sigCount, whitelist, deviceStatus ->
        SettingsUiState(
            settings = settings,
            isRealtimeRunning = rtRunning,
            signatureCount = sigCount,
            bloomBitCapacity = antivirusRepository.bloomCapacity,
            keystoreReady = keystorePassphraseManager.isHardwareKeyReady(),
            biometricAvailable = biometricLockManager.canAuthenticate(),
            biometricCapabilityLabel = biometricLockManager.capabilityLabel(),
            cleanerWhitelist = whitelist,
            deviceStatus = deviceStatus
        )
    }

    val uiState: StateFlow<SettingsUiState> = combine(
        baseFlow,
        permsFlow,
        bannerFlow
    ) { base, perms, banner ->
        base.copy(permissions = perms, statusBanner = banner)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = SettingsUiState(
            keystoreReady = keystorePassphraseManager.isHardwareKeyReady(),
            biometricAvailable = biometricLockManager.canAuthenticate(),
            biometricCapabilityLabel = biometricLockManager.capabilityLabel(),
            permissions = permissionManager.getSnapshot(),
            deviceStatus = hyperOsCompatibilityHelper.inspectDeviceStatus()
        )
    )

    fun refreshPermissions() {
        permsFlow.value = permissionManager.getSnapshot()
        deviceStatusFlow.value = hyperOsCompatibilityHelper.inspectDeviceStatus()
    }

    fun requestBiometricLockToggle(activity: FragmentActivity?, enable: Boolean) {
        if (!enable) {
            viewModelScope.launch {
                prefs.setBiometricLockEnabled(false)
                bannerFlow.value = "Biometric Security Lock disabled."
            }
            return
        }
        if (!biometricLockManager.canAuthenticate() || activity == null) {
            bannerFlow.value = "Set up a fingerprint, face unlock, or device PIN in Android Settings first."
            return
        }
        biometricLockManager.authenticate(
            activity = activity,
            title = "Enable KAAO Security Lock",
            subtitle = "Confirm biometrics or device PIN to lock KAAO on launch",
            onSuccess = {
                viewModelScope.launch {
                    prefs.setBiometricLockEnabled(true)
                    bannerFlow.value = "Hardware Biometric Security Lock enabled."
                }
            },
            onError = { err ->
                bannerFlow.value = "Biometric verification cancelled: $err"
            }
        )
    }

    fun selectAutoScanInterval(interval: AutoScanInterval) {
        viewModelScope.launch {
            prefs.setAutoScanInterval(interval)
            ScheduledAutoScanWorker.applySchedule(context, interval)
            bannerFlow.value = if (interval == AutoScanInterval.OFF) {
                "Scheduled background auto-scan disabled."
            } else {
                "Scheduled auto-scan configured: ${interval.label} (battery-safe WorkManager)."
            }
        }
    }

    fun toggleRealtimeShield(enabled: Boolean) {
        viewModelScope.launch {
            prefs.setRealtimeShieldEnabled(enabled)
            if (enabled) {
                RealtimeMonitorService.start(context)
            } else {
                RealtimeMonitorService.stop(context)
            }
        }
    }

    fun toggleDownloadsObserver(enabled: Boolean) {
        viewModelScope.launch {
            prefs.setDownloadsObserverEnabled(enabled)
            if (uiState.value.isRealtimeRunning) {
                RealtimeMonitorService.stop(context)
                RealtimeMonitorService.start(context)
            }
        }
    }

    fun toggleDeltaPackageAudit(enabled: Boolean) {
        viewModelScope.launch {
            prefs.setDeltaPackageAuditEnabled(enabled)
            if (enabled) {
                DeltaPackageAuditWorker.schedulePeriodic(context)
            } else {
                DeltaPackageAuditWorker.cancel(context)
            }
        }
    }

    fun toggleCloudHashLookup(enabled: Boolean) {
        viewModelScope.launch {
            prefs.setCloudHashLookupEnabled(enabled)
        }
    }

    fun saveVirusTotalApiKey(apiKey: String) {
        viewModelScope.launch {
            prefs.saveVirusTotalApiKey(apiKey)
            bannerFlow.value = if (apiKey.isBlank()) {
                "VirusTotal API key cleared from Android Keystore storage."
            } else {
                "VirusTotal API key encrypted with AES-256-GCM Keystore."
            }
        }
    }

    fun rebuildAndVerifyVault() {
        viewModelScope.launch {
            val result = antivirusRepository.initializeVaultAndBloomFilter()
            bannerFlow.value = when (result) {
                is BundleVerificationResult.Verified ->
                    "ECDSA-P256 verified (v${result.version}) • Bloom Filter rebuilt (${antivirusRepository.bloomItemCount} signatures, ${result.domainCount} domains)."
                is BundleVerificationResult.Rejected ->
                    "Verification warning: ${result.reason}"
            }
        }
    }

    fun syncRemoteDefinitions() {
        viewModelScope.launch {
            bannerFlow.value = "Fetching ECDSA-P256 signed definitions over certificate-pinned TLS..."
            val result = definitionFeedRepository.syncFromRemoteFeed()
            bannerFlow.value = when (result) {
                is BundleVerificationResult.Verified ->
                    "Remote feed v${result.version} verified (ECDSA-P256) • ${result.signatureCount} hashes & ${result.domainCount} domains synced."
                is BundleVerificationResult.Rejected ->
                    "Remote sync skipped/rejected: ${result.reason}"
            }
        }
    }

    fun importSignedDefinitionBundle(rawJson: String) {
        viewModelScope.launch {
            val result = antivirusRepository.importSignedJsonBundle(rawJson)
            bannerFlow.value = when (result) {
                is BundleVerificationResult.Verified ->
                    "Signed bundle v${result.version} verified & applied (+${result.signatureCount} hashes, +${result.domainCount} domains)."
                is BundleVerificationResult.Rejected ->
                    "Bundle rejected: ${result.reason}"
            }
        }
    }

    fun removeWhitelistEntry(id: Long) {
        viewModelScope.launch {
            safeDeletionRepository.removeWhitelistEntry(id)
        }
    }

    fun setAppLanguage(language: AppLanguage, activity: FragmentActivity?) {
        LocaleHelper.saveLanguageSync(context, language)
        viewModelScope.launch {
            prefs.setAppLanguage(language)
        }
        activity?.recreate()
    }

    fun clearBanner() {
        bannerFlow.value = null
    }

    fun buildAllFilesIntent(): Intent = permissionManager.buildAllFilesAccessIntent()
    fun buildUsageIntent(): Intent = permissionManager.buildUsageAccessIntent()
    fun buildOverlayIntent(): Intent = permissionManager.buildOverlayPermissionIntent()
    fun buildDndIntent(): Intent = permissionManager.buildDndAccessIntent()
    fun buildWriteSettingsIntent(): Intent = permissionManager.buildWriteSettingsIntent()
    fun buildBatteryOptimizationIntent(): Intent = hyperOsCompatibilityHelper.buildBatteryOptimizationIntent()
    fun buildHyperOsAutostartIntent(): Intent = hyperOsCompatibilityHelper.buildHyperOsAutostartIntent()
}
