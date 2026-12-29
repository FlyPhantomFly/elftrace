package io.elftrace.app.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance

/** What the accessibility guidelines (WCAG 2, level AA) ask of small text. */
internal const val SMALL_TEXT_CONTRAST = 4.5f

/** The contrast of two opaque colours: 1 for the same colour, 21 for black on white. */
internal fun contrast(a: Color, b: Color): Float {
    val (dark, light) = listOf(a.luminance(), b.luminance()).sorted()
    return (light + 0.05f) / (dark + 0.05f)
}

/** Black or white, whichever can be read on [fill]. */
internal fun readableOn(fill: Color): Color {
    val dark = Color(0xFF0A0A0A)
    return if (contrast(dark, fill) >= contrast(Color.White, fill)) dark else Color.White
}

/** This colour, moved towards white or black only as far as small text on [pages] needs. */
internal fun Color.readableOnAll(pages: List<Color>): Color {
    fun enough(color: Color) = pages.all { contrast(color, it) >= SMALL_TEXT_CONTRAST }
    if (enough(this)) return this
    val end = readableOn(pages.minBy { contrast(this, it) })
    return (1..20).firstNotNullOfOrNull { step -> lerp(this, end, step / 20f).takeIf(::enough) } ?: end
}

/** The backgrounds small text is put on. */
internal val ELFTraceColors.pages: List<Color> get() = listOf(bg, surface, card, elevated)

/** Every colour used for text, by name. */
internal val ELFTraceColors.textColors: Map<String, Color>
    get() = mapOf(
        "primary" to primary, "alive" to alive, "textPrimary" to textPrimary, "textSecondary" to textSecondary,
        "address" to address, "hexBytes" to hexBytes, "mnemonic" to mnemonic, "operands" to operands,
        "register" to register, "changedReg" to changedReg, "annotation" to annotation, "fault" to fault
    )

/**
 * The palette with every text colour readable on every page of it. The user may
 * have picked the accent and the page tint, so no fixed palette can promise that.
 */
internal fun ELFTraceColors.readable(): ELFTraceColors {
    val plain = pages
    fun Color.fixed(more: Color? = null) = readableOnAll(plain + listOfNotNull(more))
    return copy(
        // The accent also labels rows and tabs that carry a faint tint of it.
        primary = primary.fixed(),
        alive = alive.fixed(),
        textPrimary = textPrimary.fixed(),
        textSecondary = textSecondary.fixed(),
        address = address.fixed(),
        hexBytes = hexBytes.fixed(),
        mnemonic = mnemonic.fixed(),
        operands = operands.fixed(),
        register = register.fixed(),
        changedReg = changedReg.fixed(changedRegBg.compositeOver(card)),
        annotation = annotation.fixed(annotationBg.compositeOver(card)),
        fault = fault.fixed()
    ).let { it.copy(onPrimary = readableOn(it.primary)) }
}
