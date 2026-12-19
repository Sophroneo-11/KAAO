package com.kaao.security.ui.antivirus

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudSync
import androidx.compose.material.icons.outlined.DeleteForever
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.GppBad
import androidx.compose.material.icons.outlined.GppGood
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.PrivacyTip
import androidx.compose.material.icons.outlined.RestoreFromTrash
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.kaao.security.R
import com.kaao.security.core.util.ByteFormatters
import com.kaao.security.domain.model.PrivacyAuditFinding
import com.kaao.security.domain.model.QuarantineItem
import com.kaao.security.domain.model.QuarantineItemType
import com.kaao.security.domain.model.StalkerwareFinding
import com.kaao.security.domain.model.ThreatFinding
import com.kaao.security.ui.components.CyberGradientButton
import com.kaao.security.ui.components.SectionHeader
import com.kaao.security.ui.components.SecurityCard
import com.kaao.security.ui.components.SeverityPill
import com.kaao.security.ui.components.StatusTag
import com.kaao.security.ui.theme.KaaoColors
import com.kaao.security.ui.theme.accentColor

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AntivirusScreen(
    viewModel: AntivirusViewModel = hiltViewModel()
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var pendingShredItemId by rememberSaveable { mutableStateOf<String?>(null) }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        viewModel.reconcileQuarantine()
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Engine & Scan Controls Card
        item {
            SecurityCard(borderColor = KaaoColors.AntivirusTeal.copy(alpha = 0.5f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.av_title),
                            style = MaterialTheme.typography.titleMedium,
                            color = KaaoColors.CyberEmerald
                        )
                        Text(
                            text = "Bloom Filter (${state.signatureCount} vault sigs) • Def v${state.definitionVersion}",
                            style = MaterialTheme.typography.labelSmall,
                            color = KaaoColors.AntivirusTeal
                        )
                    }
                    Icon(
                        imageVector = if (state.threats.isEmpty()) Icons.Outlined.GppGood else Icons.Outlined.GppBad,
                        contentDescription = null,
                        tint = if (state.threats.isEmpty()) KaaoColors.CyberEmerald else KaaoColors.ThreatCrimson
                    )
                }

                if (state.progress.isScanning) {
                    Spacer(modifier = Modifier.height(12.dp))
                    val fraction = if (state.progress.totalCount > 0) {
                        state.progress.scannedCount.toFloat() / state.progress.totalCount.toFloat()
                    } else {
                        0f
                    }
                    Text(
                        text = "${state.progress.stage}: ${state.progress.currentTarget}",
                        style = MaterialTheme.typography.bodySmall,
                        color = KaaoColors.TextPrimary,
                        maxLines = 1
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { fraction.coerceIn(0f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(4.dp)),
                        color = KaaoColors.CyberEmerald,
                        trackColor = KaaoColors.SurfaceElevated
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "${state.progress.scannedCount} / ${state.progress.totalCount} inspected",
                        style = MaterialTheme.typography.labelSmall,
                        color = KaaoColors.TextSecondary
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))
                CyberGradientButton(
                    text = if (state.progress.isScanning) {
                        stringResource(R.string.av_scanning)
                    } else {
                        stringResource(R.string.av_quick_scan)
                    },
                    icon = Icons.Outlined.GppGood,
                    brush = KaaoColors.AntivirusGradient,
                    isLoading = state.progress.isScanning,
                    onClick = { viewModel.startQuickAppScan() }
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = { viewModel.startDeepScanService() },
                        enabled = !state.progress.isScanning,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(stringResource(R.string.av_deep_apks))
                    }
                    OutlinedButton(
                        onClick = { viewModel.runStalkerwareAudit() },
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Outlined.Policy, contentDescription = null)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.av_privilege_audit))
                    }
                }
            }
        }

        if (!state.cloudLookupFeedback.isNullOrBlank()) {
            item {
                SecurityCard(
                    borderColor = KaaoColors.ShieldCyan,
                    containerColor = KaaoColors.ShieldCyanContainer.copy(alpha = 0.35f)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = state.cloudLookupFeedback.orEmpty(),
                            style = MaterialTheme.typography.bodySmall,
                            color = KaaoColors.TextPrimary,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { viewModel.clearCloudFeedback() }) {
                            Text("OK")
                        }
                    }
                }
            }
        }

        // Category Filter Tabs
        item {
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChip(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    label = { Text("${stringResource(R.string.av_tab_threats)} (${state.threats.size})") }
                )
                FilterChip(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    label = { Text("${stringResource(R.string.av_tab_stalkerware)} (${state.stalkerwareFindings.size})") }
                )
                FilterChip(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    label = { Text("${stringResource(R.string.av_tab_privacy)} (${state.privacyFindings.size})") }
                )
                FilterChip(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    label = { Text("${stringResource(R.string.av_tab_quarantine)} (${state.quarantineItems.size})") }
                )
            }
        }

        when (selectedTab) {
            0 -> {
                if (state.threats.isEmpty()) {
                    item {
                        SecurityCard {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Outlined.VerifiedUser,
                                    contentDescription = null,
                                    tint = KaaoColors.CyberEmerald
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Text(
                                        text = "No Active Malware or Suspicious APKs",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = KaaoColors.CyberEmerald
                                    )
                                    Text(
                                        text = "All scanned packages passed Bloom filter vault & DEX heuristic analysis.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = KaaoColors.TextSecondary
                                    )
                                }
                            }
                        }
                    }
                } else {
                    items(state.threats, key = { it.id }) { finding ->
                        ThreatRemediationCard(
                            finding = finding,
                            onUninstall = { pkg ->
                                runCatching { context.startActivity(viewModel.buildUninstallIntent(pkg)) }
                            },
                            onQuarantine = { viewModel.quarantineThreat(finding) },
                            onVerifyCloud = { viewModel.verifyFindingInCloud(finding) },
                            onWhitelist = { pkg -> viewModel.whitelistPackage(pkg, finding.title) },
                            onDismiss = { viewModel.dismissFinding(finding.id) }
                        )
                    }
                }
            }

            1 -> {
                if (state.stalkerwareFindings.isEmpty()) {
                    item {
                        SecurityCard {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Outlined.VerifiedUser,
                                    contentDescription = null,
                                    tint = KaaoColors.CyberEmerald
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Text(
                                        text = "Privilege Surface Clean",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = KaaoColors.CyberEmerald
                                    )
                                    Text(
                                        text = "No third-party apps hold suspicious Device Admin, Accessibility, Notification Listener, or Usage Access combinations.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = KaaoColors.TextSecondary
                                    )
                                }
                            }
                        }
                    }
                } else {
                    items(state.stalkerwareFindings, key = { it.packageName }) { finding ->
                        StalkerwareRemediationCard(
                            finding = finding,
                            onRevokePrivilege = { priv ->
                                runCatching { context.startActivity(viewModel.buildPrivilegeRevokeIntent(priv)) }
                            },
                            onUninstall = {
                                runCatching { context.startActivity(viewModel.buildUninstallIntent(finding.packageName)) }
                            },
                            onWhitelist = {
                                viewModel.whitelistPackage(finding.packageName, finding.appName)
                            }
                        )
                    }
                }
            }

            2 -> {
                if (state.privacyFindings.isEmpty()) {
                    item {
                        SecurityCard {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Outlined.PrivacyTip,
                                    contentDescription = null,
                                    tint = KaaoColors.CyberEmerald
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Text(
                                        text = "No Multi-Permission Privacy Outliers",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = KaaoColors.CyberEmerald
                                    )
                                    Text(
                                        text = "Run a Quick Scan or Privilege Audit to inspect granted camera, mic, SMS, call log, and background GPS permissions.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = KaaoColors.TextSecondary
                                    )
                                }
                            }
                        }
                    }
                } else {
                    items(state.privacyFindings, key = { it.packageName }) { finding ->
                        PrivacyAuditCard(
                            finding = finding,
                            onInspectPermissions = {
                                runCatching { context.startActivity(viewModel.buildAppDetailsIntent(finding.packageName)) }
                            }
                        )
                    }
                }
            }

            else -> {
                if (state.quarantineItems.isEmpty()) {
                    item {
                        SecurityCard {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Outlined.Lock,
                                    contentDescription = null,
                                    tint = KaaoColors.AntivirusTeal
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Text(
                                        text = "AES-256-GCM Quarantine Vault Empty",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = KaaoColors.CyberEmerald
                                    )
                                    Text(
                                        text = "Isolated threat files are encrypted in private non-executable storage and tracked in SQLCipher.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = KaaoColors.TextSecondary
                                    )
                                }
                            }
                        }
                    }
                } else {
                    items(state.quarantineItems, key = { it.id }) { item ->
                        QuarantineItemCard(
                            item = item,
                            onRestore = { viewModel.restoreQuarantined(item.id) },
                            onUninstallPkg = item.packageName?.let { pkg ->
                                { runCatching { context.startActivity(viewModel.buildUninstallIntent(pkg)) } }
                            },
                            onRequestShred = { pendingShredItemId = item.id }
                        )
                    }
                }
            }
        }

        // Recent Scan History
        if (state.scanHistory.isNotEmpty()) {
            item {
                SectionHeader(title = "Recent Scan Audit Log")
                Spacer(modifier = Modifier.height(6.dp))
                SecurityCard {
                    state.scanHistory.take(5).forEachIndexed { idx, entry ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column {
                                Text(
                                    text = entry.scanType.replace('_', ' '),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = KaaoColors.TextPrimary
                                )
                                Text(
                                    text = "${entry.scannedItems} items • ${entry.threatsFound} threats • ${entry.stalkerwareFound} privileged",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = KaaoColors.TextSecondary
                                )
                            }
                            Text(
                                text = ByteFormatters.formatTimestamp(entry.completedAtMillis),
                                style = MaterialTheme.typography.labelSmall,
                                color = KaaoColors.TextMuted
                            )
                        }
                        if (idx < minOf(state.scanHistory.size, 5) - 1) {
                            Spacer(modifier = Modifier.height(8.dp))
                            HorizontalDivider(color = KaaoColors.SurfaceBorder)
                            Spacer(modifier = Modifier.height(8.dp))
                        }
                    }
                }
            }
        }
    }

    val shredTarget = state.quarantineItems.firstOrNull { it.id == pendingShredItemId }
    if (shredTarget != null) {
        AlertDialog(
            onDismissRequest = { pendingShredItemId = null },
            containerColor = KaaoColors.SurfaceDark,
            title = {
                Text(
                    text = "Permanently Shred ${shredTarget.title}?",
                    color = KaaoColors.TextPrimary
                )
            },
            text = {
                Text(
                    text = "This zeroes and destroys the AES-256-GCM quarantined container (${ByteFormatters.formatBytes(shredTarget.sizeBytes)}) so it can never be restored.",
                    style = MaterialTheme.typography.bodySmall,
                    color = KaaoColors.TextSecondary
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        viewModel.shredQuarantined(shredTarget.id)
                        pendingShredItemId = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = KaaoColors.ThreatCrimson)
                ) {
                    Text(stringResource(R.string.av_shred_btn))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingShredItemId = null }) {
                    Text(stringResource(R.string.action_close))
                }
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ThreatRemediationCard(
    finding: ThreatFinding,
    onUninstall: (String) -> Unit,
    onQuarantine: () -> Unit,
    onVerifyCloud: () -> Unit,
    onWhitelist: (String) -> Unit,
    onDismiss: () -> Unit
) {
    SecurityCard(borderColor = finding.severity.accentColor().copy(alpha = 0.65f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = finding.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = KaaoColors.TextPrimary
                )
                Text(
                    text = "${finding.family} • Score ${finding.riskScore}/100",
                    style = MaterialTheme.typography.bodySmall,
                    color = finding.severity.accentColor()
                )
            }
            SeverityPill(label = finding.severity.label, severity = finding.severity)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = "Source: ${finding.source.label} • SHA-256: ${finding.sha256.take(16)}...",
            style = MaterialTheme.typography.labelSmall,
            color = KaaoColors.TextMuted
        )
        Spacer(modifier = Modifier.height(8.dp))
        finding.reasons.forEach { reason ->
            Text(
                text = "• $reason",
                style = MaterialTheme.typography.bodySmall,
                color = KaaoColors.TextPrimary
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (!finding.packageName.isNullOrBlank() && !finding.isSystemApp) {
                Button(
                    onClick = { onUninstall(finding.packageName) },
                    colors = ButtonDefaults.buttonColors(containerColor = KaaoColors.ThreatCrimson)
                ) {
                    Icon(Icons.Outlined.DeleteOutline, contentDescription = null)
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Uninstall")
                }
            }
            Button(
                onClick = onQuarantine,
                colors = ButtonDefaults.buttonColors(
                    containerColor = KaaoColors.AntivirusTeal,
                    contentColor = KaaoColors.ObsidianBg
                )
            ) {
                Icon(Icons.Outlined.Lock, contentDescription = null)
                Spacer(modifier = Modifier.width(4.dp))
                Text(stringResource(R.string.av_quarantine_btn))
            }
            OutlinedButton(onClick = onVerifyCloud) {
                Icon(Icons.Outlined.CloudSync, contentDescription = null)
                Spacer(modifier = Modifier.width(4.dp))
                Text("Cloud Hash Check")
            }
            if (!finding.packageName.isNullOrBlank()) {
                TextButton(onClick = { onWhitelist(finding.packageName) }) {
                    Text("Trust App")
                }
            } else {
                TextButton(onClick = onDismiss) {
                    Text("Dismiss")
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PrivacyAuditCard(
    finding: PrivacyAuditFinding,
    onInspectPermissions: () -> Unit
) {
    SecurityCard(borderColor = finding.severity.accentColor().copy(alpha = 0.55f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = finding.appName,
                    style = MaterialTheme.typography.titleMedium,
                    color = KaaoColors.TextPrimary
                )
                Text(
                    text = "${finding.packageName} • ${finding.installerSource}",
                    style = MaterialTheme.typography.bodySmall,
                    color = KaaoColors.TextSecondary
                )
            }
            SeverityPill(label = "${finding.riskScore}/100", severity = finding.severity)
        }
        Spacer(modifier = Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            finding.permissions.forEach { perm ->
                StatusTag(label = perm.label, accent = KaaoColors.WarningAmber)
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedButton(onClick = onInspectPermissions) {
            Text("Inspect App Permissions")
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun QuarantineItemCard(
    item: QuarantineItem,
    onRestore: () -> Unit,
    onUninstallPkg: (() -> Unit)?,
    onRequestShred: () -> Unit
) {
    SecurityCard(borderColor = KaaoColors.AntivirusTeal.copy(alpha = 0.55f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = item.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = KaaoColors.TextPrimary
                )
                Text(
                    text = "${item.family} • ${ByteFormatters.formatBytes(item.sizeBytes)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = KaaoColors.AntivirusTeal
                )
            }
            SeverityPill(label = item.itemType.name, severity = item.severity)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = item.reasonSummary,
            style = MaterialTheme.typography.bodySmall,
            color = KaaoColors.TextPrimary
        )
        Text(
            text = "SHA-256: ${item.sha256.take(16)}... • ${ByteFormatters.formatTimestamp(item.quarantinedAtMillis)}",
            style = MaterialTheme.typography.labelSmall,
            color = KaaoColors.TextMuted
        )
        Spacer(modifier = Modifier.height(10.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (item.itemType == QuarantineItemType.FILE) {
                OutlinedButton(onClick = onRestore) {
                    Icon(Icons.Outlined.RestoreFromTrash, contentDescription = null)
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(stringResource(R.string.av_restore_btn))
                }
            } else if (onUninstallPkg != null) {
                Button(
                    onClick = onUninstallPkg,
                    colors = ButtonDefaults.buttonColors(containerColor = KaaoColors.ThreatCrimson)
                ) {
                    Icon(Icons.Outlined.DeleteOutline, contentDescription = null)
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Uninstall")
                }
            }
            OutlinedButton(onClick = onRequestShred) {
                Icon(Icons.Outlined.DeleteForever, contentDescription = null, tint = KaaoColors.ThreatCrimson)
                Spacer(modifier = Modifier.width(4.dp))
                Text(stringResource(R.string.av_shred_btn), color = KaaoColors.ThreatCrimson)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun StalkerwareRemediationCard(
    finding: StalkerwareFinding,
    onRevokePrivilege: (com.kaao.security.domain.model.StalkerwarePrivilege) -> Unit,
    onUninstall: () -> Unit,
    onWhitelist: () -> Unit
) {
    SecurityCard(borderColor = finding.severity.accentColor().copy(alpha = 0.65f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = finding.appName,
                    style = MaterialTheme.typography.titleMedium,
                    color = KaaoColors.TextPrimary
                )
                Text(
                    text = "${finding.packageName} • ${finding.installerSource}",
                    style = MaterialTheme.typography.bodySmall,
                    color = KaaoColors.TextSecondary
                )
            }
            SeverityPill(label = "${finding.riskScore}/100", severity = finding.severity)
        }
        Spacer(modifier = Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            finding.privileges.forEach { priv ->
                StatusTag(label = priv.label, accent = KaaoColors.WarningAmber)
            }
            if (!finding.hasLauncherIcon) {
                StatusTag(label = "Hidden Icon", accent = KaaoColors.ThreatCrimson)
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = finding.advisory,
            style = MaterialTheme.typography.bodySmall,
            color = KaaoColors.TextPrimary
        )
        Spacer(modifier = Modifier.height(10.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            finding.privileges.firstOrNull()?.let { primaryPriv ->
                Button(
                    onClick = { onRevokePrivilege(primaryPriv) },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = KaaoColors.WarningAmber,
                        contentColor = KaaoColors.ObsidianBg
                    )
                ) {
                    Text("Revoke ${primaryPriv.label}")
                }
            }
            OutlinedButton(onClick = onUninstall) {
                Text("Uninstall")
            }
            TextButton(onClick = onWhitelist) {
                Text("Trust")
            }
        }
    }
}
