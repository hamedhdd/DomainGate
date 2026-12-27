package com.domaingate.authenticator.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// DomainGate Graphite-Ink + Warm Alabaster + Steel-Cobalt palette (strict unslop Operate system)
val GraphiteInk = Color(0xFF14161A)
val GraphiteMuted = Color(0xFF4B5563)
val AlabasterBg = Color(0xFFF6F6F4)
val CardWhite = Color(0xFFFFFFFF)
val HairlineBorder = Color(0xFFE2E4E8)
val SteelCobalt = Color(0xFF1B56C6)
val ApproveGreen = Color(0xFF157A4B)
val DenyRed = Color(0xFFB91C1C)
val WarnAmber = Color(0xFFB45309)

private val DomainGateColorScheme = lightColorScheme(
    primary = SteelCobalt,
    onPrimary = Color.White,
    background = AlabasterBg,
    onBackground = GraphiteInk,
    surface = CardWhite,
    onSurface = GraphiteInk,
    surfaceVariant = Color(0xFFECEEF1),
    onSurfaceVariant = GraphiteMuted,
    outline = HairlineBorder,
    error = DenyRed,
    onError = Color.White
)

@Composable
fun DomainGateTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DomainGateColorScheme,
        content = content
    )
}
