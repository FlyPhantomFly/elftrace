package io.elftrace.app.ui.theme

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.LocalOverscrollConfiguration
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.text.font.FontFamily

private val DarkScheme = darkColorScheme(
    primary = DarkThemeColors.primary,
    background = DarkThemeColors.bg,
    surface = DarkThemeColors.surface,
    onBackground = DarkThemeColors.textPrimary,
    onSurface = DarkThemeColors.textPrimary
)

private val LightScheme = lightColorScheme(
    primary = LightThemeColors.primary,
    background = LightThemeColors.bg,
    surface = LightThemeColors.surface,
    onBackground = LightThemeColors.textPrimary,
    onSurface = LightThemeColors.textPrimary
)

/** How much of the wallpaper colour goes into the page background. */
internal const val WALLPAPER_TINT = 0.18f

/** Upstream callers pass just the day/night switch. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ELFTraceTheme(
    darkTheme: Boolean,
    content: @Composable () -> Unit
) {
    ELFTraceTheme(
        mode = if (darkTheme) ThemeMode.Dark else ThemeMode.Light,
        content = content
    )
}

/**
 * Render the app with one appearance. [mode] picks the palette (AMOLED is the
 * dark one with black surfaces), [accent] recolours the primary tint and
 * [codeFont] is the family code panes request through [LocalCodeFontFamily].
 *
 * Text scale is applied at the composition root (via LocalDensity) in
 * MainActivity so dialogs and system-measured text follow it too.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ELFTraceTheme(
    mode: ThemeMode = ThemeMode.Dark,
    accent: AccentPreset = AccentPreset.Teal,
    codeFont: CodeFont = CodeFont.Mono,
    systemDark: Boolean = true,
    customAccent: Color? = null,
    wallpaper: Color? = null,
    customCodeFont: FontFamily? = null,
    language: AppLanguage = AppLanguage.English,
    content: @Composable () -> Unit
) {
    val dark = when (mode) {
        ThemeMode.Dark, ThemeMode.Amoled -> true
        ThemeMode.Light -> false
        ThemeMode.Auto -> systemDark
    }
    val base = when {
        mode == ThemeMode.Amoled -> AmoledThemeColors
        dark -> DarkThemeColors
        else -> LightThemeColors
    }
    val accentColor = customAccent ?: accent.color
    val colors = base.withAccent(accentColor).let { palette ->
        // A tint, so text stays readable whatever colour was picked.
        wallpaper?.let { palette.copy(bg = lerp(palette.bg, it, WALLPAPER_TINT)) } ?: palette
    }
    val scheme = (if (dark) DarkScheme else LightScheme).copy(
        primary = accentColor,
        onPrimary = if (dark) Color(0xFF0A0A0A) else Color.White
    )

    CompositionLocalProvider(
        LocalELFTraceColors provides colors,
        LocalCodeFontFamily provides (customCodeFont ?: codeFont.family),
        LocalUiLanguage provides language,
        LocalOverscrollConfiguration provides null
    ) {
        MaterialTheme(
            colorScheme = scheme,
            typography = Typography,
            content = content
        )
    }
}
