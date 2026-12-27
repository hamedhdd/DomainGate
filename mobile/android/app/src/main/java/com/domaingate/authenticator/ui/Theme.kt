package com.domaingate.authenticator.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// DomainGate Graphite + Steel-Cobalt dual Light/Dark Operate palette (follows device theme)
val SteelCobaltLight = Color(0xFF1B56C6)
val SteelCobaltDark = Color(0xFF5B92FF)
val ApproveGreen = Color(0xFF157A4B)
val ApproveGreenDark = Color(0xFF22A06B)
val DenyRed = Color(0xFFB91C1C)
val DenyRedDark = Color(0xFFEF4444)
val WarnAmber = Color(0xFFB45309)
val WarnAmberDark = Color(0xFFF59E0B)

private val LightColorScheme = lightColorScheme(
    primary = SteelCobaltLight,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE8F0FE),
    onPrimaryContainer = Color(0xFF103885),
    background = Color(0xFFF6F6F4),
    onBackground = Color(0xFF14161A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF14161A),
    surfaceVariant = Color(0xFFECEEF1),
    onSurfaceVariant = Color(0xFF4B5563),
    outline = Color(0xFFE2E4E8),
    error = DenyRed,
    onError = Color.White
)

private val DarkColorScheme = darkColorScheme(
    primary = SteelCobaltDark,
    onPrimary = Color(0xFF0A1931),
    primaryContainer = Color(0xFF1A2D4F),
    onPrimaryContainer = Color(0xFFD6E4FF),
    background = Color(0xFF0D1117),
    onBackground = Color(0xFFF3F4F6),
    surface = Color(0xFF161B22),
    onSurface = Color(0xFFF3F4F6),
    surfaceVariant = Color(0xFF21262D),
    onSurfaceVariant = Color(0xFF9CA3AF),
    outline = Color(0xFF30363D),
    error = DenyRedDark,
    onError = Color(0xFF1F0909)
)

@Composable
fun DomainGateTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme,
        content = content
    )
}
