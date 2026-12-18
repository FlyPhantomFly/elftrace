package io.elftrace.app.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density

/** Largest system font scale a fixed-column monospace list is laid out at. */
internal const val CODE_FONT_SCALE_CAP = 1.15f

/**
 * Caps the system font scale for [content], used by the disassembly and hex
 * lists.
 *
 * Those rows split the width into fixed address, opcode and operand columns. An
 * enlarged system font widens the text without widening the dp column it sits
 * in, so opcodes ellipsise and short operands wrap mid-line. Capping the scale
 * keeps the columns aligned; everything outside the list still scales normally.
 */
@Composable
internal fun ClampedCodeFontScale(
    max: Float = CODE_FONT_SCALE_CAP,
    content: @Composable () -> Unit
) {
    val density = LocalDensity.current
    if (density.fontScale <= max) {
        content()
    } else {
        CompositionLocalProvider(
            LocalDensity provides Density(density.density, max),
            content = content
        )
    }
}
