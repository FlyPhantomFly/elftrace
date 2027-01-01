package io.elftrace.app.ui.theme

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.LocalOverscrollConfiguration
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.remember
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

/** Shorter rows and tighter margins, from the appearance settings. */
val LocalCompactRows = compositionLocalOf { false }

/** How much of the wallpaper color goes into the page background. */
internal const val WALLPAPER_TINT = 0.18f

/** The palette of one appearance, with text that can be read on all its pages. */
internal fun themeColors(
    mode: ThemeMode,
    dark: Boolean,
    accent: AccentPreset = AccentPreset.Teal,
    customAccent: Color? = null,
    wallpaper: Color? = null
): ELFTraceColors {
    val base = when {
        mode == ThemeMode.Amoled -> AmoledThemeColors
        mode == ThemeMode.Phantom -> PhantomThemeColors
        dark -> DarkThemeColors
        else -> LightThemeColors
    }
    // Phantom has an accent of its own until the user picks another than the default.
    val own = mode == ThemeMode.Phantom && customAccent == null && accent == AccentPreset.Teal
    val accented = if (own) base else base.withAccent(customAccent ?: accent.color)
    return accented
        .let { palette -> wallpaper?.let { palette.copy(bg = lerp(palette.bg, it, WALLPAPER_TINT)) } ?: palette }
        .readable()
}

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
 * dark one with black surfaces), [accent] recolors the primary tint and
 * [codeFont] is the family code panes request through [LocalCodeFontFamily].
 *
 * Text scale is applied at the composition root (via LocalDensity) in
 * AppActivity so dialogs and system-measured text follow it too.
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
    compactRows: Boolean = false,
    content: @Composable () -> Unit
) {
    val dark = when (mode) {
        ThemeMode.Dark, ThemeMode.Amoled, ThemeMode.Phantom -> true
        ThemeMode.Light -> false
        ThemeMode.Auto -> systemDark
    }
    val colors = remember(mode, dark, accent, customAccent, wallpaper) {
        themeColors(mode, dark, accent, customAccent, wallpaper)
    }
    val scheme = (if (dark) DarkScheme else LightScheme).copy(
        primary = colors.primary,
        onPrimary = colors.onPrimary,
        background = colors.bg,
        surface = colors.surface
    )

    CompositionLocalProvider(
        LocalELFTraceColors provides colors,
        LocalCodeFontFamily provides (customCodeFont ?: codeFont.family),
        LocalUiLanguage provides language,
        LocalCompactRows provides compactRows,
        LocalOverscrollConfiguration provides null
    ) {
        MaterialTheme(
            colorScheme = scheme,
            typography = Typography,
            content = content
        )
    }
}
