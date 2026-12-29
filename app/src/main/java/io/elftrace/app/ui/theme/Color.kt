package io.elftrace.app.ui.theme

import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily

data class ELFTraceColors(
    val bg: Color,
    val surface: Color,
    val card: Color,
    val elevated: Color,
    val elevatedBorder: Color,
    val border: Color,
    val primary: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val address: Color,
    val hexBytes: Color,
    val mnemonic: Color,
    val operands: Color,
    val register: Color,
    val changedReg: Color,
    val changedRegBg: Color,
    val annotation: Color,
    val annotationBg: Color,
    val fault: Color,
    val isDark: Boolean,
    /** What is alive or was just found: a running job, a new finding. */
    val alive: Color = primary,
    /** Text and icons on a button filled with [primary]. */
    val onPrimary: Color = readableOn(primary)
)

// Dark palette: charcoal base, not pure black.
val DarkThemeColors = ELFTraceColors(
    bg = Color(0xFF181A1F),
    surface = Color(0xFF21252B),
    card = Color(0xFF282C34),
    elevated = Color(0xFF2E333C),
    elevatedBorder = Color(0xFF474E5B),
    border = Color(0xFF3E4451),
    primary = Color(0xFF2CA1B6), // Calmer teal-cyan (4.6:1 on card, 5.7:1 on page).
    textPrimary = Color(0xFFECEFF1),
    textSecondary = Color(0xFF90A4AE),
    address = Color(0xFF6FB573), // Softer sage green (5.7:1 on card).
    hexBytes = Color(0xFF7F97A3), // 4.6:1 on card.
    mnemonic = Color(0xFF6CB6E8), // Softer sky blue (6.3:1 on card).
    operands = Color(0xFFC5CFD6),
    register = Color(0xFFE6C06A), // Dimmed amber.
    changedReg = Color(0xFFFF5252),
    changedRegBg = Color(0x33FF5252),
    annotation = Color(0xFFD4A72C), // Desaturated gold: reads as a comment, not a headline.
    annotationBg = Color(0x1FD4A72C), // 12% of the same gold, a faint badge.
    fault = Color(0xFFE8936B), // Warm rust: a stop that is a fault, not a finish.
    isDark = true
)

// Light palette: soft, blended surfaces.
val LightThemeColors = ELFTraceColors(
    bg = Color(0xFFF4F6F8), // Off-white paper.
    surface = Color(0xFFFFFFFF),
    card = Color(0xFFF1F5F9), // Slate step below surface, as dark's #282C34 is below #21252B.
    elevated = Color(0xFFFFFFFF), // White over off-white paper; shadow and border carry the lift.
    elevatedBorder = Color(0xFFCBD5E1),
    border = Color(0xFFE2E8F0),
    primary = Color(0xFF0369A1), // Sky blue, deep enough for 11.5sp text (5.6:1 on the page).
    textPrimary = Color(0xFF1E293B), // Charcoal text.
    textSecondary = Color(0xFF5E6E85), // 4.7:1 on the slate card; #64748B was 4.3:1 there.
    address = Color(0xFF15803D), // Forest green, 4.6:1 on the slate card.
    hexBytes = Color(0xFF5E6E85), // Muted slate grey
    mnemonic = Color(0xFF0270AB), // Keyword blue, 4.9:1 on card.
    operands = Color(0xFF1E293B), // Charcoal operands.
    register = Color(0xFFA65A04), // Deep amber, 4.7:1 on card.
    changedReg = Color(0xFFDC2626), // Crimson.
    changedRegBg = Color(0xFFFFEBE9), // Soft pink-red highlight.
    annotation = Color(0xFF9C5C05), // Warm amber, the day-mode sibling of dark's #D4A72C (5.4:1 on card)
    annotationBg = Color(0xFFFCF3E2), // Amber-tinted badge fill.
    fault = Color(0xFFB04A22), // Day-mode rust, 6.3:1 on card.
    isDark = false
)

val LocalELFTraceColors = compositionLocalOf { DarkThemeColors }

/** Code text family chosen in Appearance; monospace unless the user picks another. */
val LocalCodeFontFamily = compositionLocalOf<FontFamily> { FontFamily.Monospace }

/** True when the appearance asks for the AMOLED palette (pure black). */
val AmoledThemeColors = DarkThemeColors.copy(
    bg = Color(0xFF000000),
    surface = Color(0xFF0A0A0A),
    card = Color(0xFF121212),
    elevated = Color(0xFF161616),
    elevatedBorder = Color(0xFF2E2E2E),
    border = Color(0xFF242424)
)

/**
 * "Phantom": a night sky, steel lines, pale strokes, and violet only for what is
 * alive or found.
 */
val PhantomThemeColors = DarkThemeColors.copy(
    bg = Color(0xFF081831),
    surface = Color(0xFF0C1F3D),
    card = Color(0xFF11294B),
    elevated = Color(0xFF163258),
    elevatedBorder = Color(0xFF2F789F),
    border = Color(0xFF1D5180),
    primary = Color(0xFF7CC4EE),
    textPrimary = Color(0xFFE8F2FA),
    textSecondary = Color(0xFF9DB6CE),
    address = Color(0xFF7FD1B9),
    hexBytes = Color(0xFF8FAAC4),
    mnemonic = Color(0xFF9FD4F0),
    operands = Color(0xFFCBDCEB),
    alive = Color(0xFFC79BFB) // The eyes' violet (#A855F7), light enough to read.
)

/** Accent applied over the palette; code colours stay as designed. */
fun ELFTraceColors.withAccent(accent: Color): ELFTraceColors =
    copy(primary = accent, alive = if (alive == primary) accent else alive)

// Fallback accents for code outside a composition.
val CyanAccent get() = Color(0xFF00ACC1)
val GreenAccent get() = Color(0xFF4CAF50)
val RedAccent get() = Color(0xFFE53935)
