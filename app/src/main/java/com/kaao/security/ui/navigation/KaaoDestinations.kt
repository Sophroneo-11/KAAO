package com.kaao.security.ui.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CleaningServices
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.SportsEsports
import androidx.compose.material.icons.outlined.VpnLock
import androidx.annotation.StringRes
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import com.kaao.security.R
import com.kaao.security.ui.theme.KaaoColors

enum class KaaoDestination(
    val route: String,
    val label: String,
    @StringRes val labelRes: Int,
    val icon: ImageVector,
    val accentColor: Color,
    val indicatorContainer: Color,
    val showInBottomBar: Boolean = true
) {
    WELCOME(
        route = "welcome",
        label = "Welcome",
        labelRes = R.string.nav_welcome,
        icon = Icons.Outlined.Security,
        accentColor = KaaoColors.CyberEmerald,
        indicatorContainer = KaaoColors.CyberEmeraldContainer,
        showInBottomBar = false
    ),
    DASHBOARD(
        route = "dashboard",
        label = "Home",
        labelRes = R.string.nav_home,
        icon = Icons.Outlined.Dashboard,
        accentColor = KaaoColors.CyberEmerald,
        indicatorContainer = KaaoColors.CyberEmeraldContainer
    ),
    ANTIVIRUS(
        route = "antivirus",
        label = "Scan",
        labelRes = R.string.nav_scan,
        icon = Icons.Outlined.Security,
        accentColor = KaaoColors.AntivirusTeal,
        indicatorContainer = KaaoColors.CyberEmeraldContainer
    ),
    CLEANER(
        route = "cleaner",
        label = "Cleaner",
        labelRes = R.string.nav_cleaner,
        icon = Icons.Outlined.CleaningServices,
        accentColor = KaaoColors.CleanerCobalt,
        indicatorContainer = KaaoColors.CleanerContainer
    ),
    GAME_BOOSTER(
        route = "booster",
        label = "Booster",
        labelRes = R.string.nav_booster,
        icon = Icons.Outlined.SportsEsports,
        accentColor = KaaoColors.BoosterViolet,
        indicatorContainer = KaaoColors.BoosterVioletContainer
    ),
    WEB_SHIELD(
        route = "shield",
        label = "Shield",
        labelRes = R.string.nav_shield,
        icon = Icons.Outlined.VpnLock,
        accentColor = KaaoColors.ShieldCyan,
        indicatorContainer = KaaoColors.ShieldCyanContainer
    ),
    SETTINGS(
        route = "settings",
        label = "Settings",
        labelRes = R.string.nav_settings,
        icon = Icons.Outlined.Settings,
        accentColor = KaaoColors.ShieldCyan,
        indicatorContainer = KaaoColors.ShieldCyanContainer,
        showInBottomBar = false
    )
}
