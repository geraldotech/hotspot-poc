package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColorScheme =
  darkColorScheme(
    primary = SignalCyan400,
    onPrimary = Slate950,
    primaryContainer = SignalCyan900,
    onPrimaryContainer = Slate50,
    secondary = VerifiedGreen400,
    onSecondary = Slate950,
    secondaryContainer = VerifiedGreenContainerDark,
    onSecondaryContainer = VerifiedGreenContainerLight,
    tertiary = WarningAmber400,
    onTertiary = Slate950,
    tertiaryContainer = WarningAmberContainerDark,
    onTertiaryContainer = WarningAmberContainerLight,
    error = DeniedRed400,
    onError = Slate950,
    errorContainer = DeniedRedContainerDark,
    onErrorContainer = DeniedRedContainerLight,
    background = Slate950,
    onBackground = Slate100,
    surface = Slate900,
    onSurface = Slate100,
    surfaceVariant = Slate800,
    onSurfaceVariant = Slate300,
    outline = Slate700,
  )

private val LightColorScheme =
  lightColorScheme(
    primary = SignalCyan600,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0F2FE),
    onPrimaryContainer = SignalCyan900,
    secondary = VerifiedGreen700,
    onSecondary = Color.White,
    secondaryContainer = VerifiedGreenContainerLight,
    onSecondaryContainer = VerifiedGreenContainerDark,
    tertiary = WarningAmber700,
    onTertiary = Color.White,
    tertiaryContainer = WarningAmberContainerLight,
    onTertiaryContainer = WarningAmberContainerDark,
    error = DeniedRed600,
    onError = Color.White,
    errorContainer = DeniedRedContainerLight,
    onErrorContainer = DeniedRedContainerDark,
    background = Slate50,
    onBackground = Slate900,
    surface = Color.White,
    onSurface = Slate900,
    surfaceVariant = Slate100,
    onSurfaceVariant = Slate700,
    outline = Slate300,
  )

@Composable
fun HotspotPocTheme(
  darkTheme: Boolean = isSystemInDarkTheme(),
  content: @Composable () -> Unit,
) {
  val scheme = if (darkTheme) DarkColorScheme else LightColorScheme
  MaterialTheme(colorScheme = scheme, typography = AppTypography, content = content)
}
