package io.elftrace.app.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import io.elftrace.app.ui.theme.AccentPreset
import io.elftrace.app.ui.theme.ELFTraceColors
import io.elftrace.app.ui.theme.SMALL_TEXT_CONTRAST
import io.elftrace.app.ui.theme.ThemeMode
import io.elftrace.app.ui.theme.contrast
import io.elftrace.app.ui.theme.pages
import io.elftrace.app.ui.theme.textColors
import io.elftrace.app.ui.theme.themeColors
import org.junit.Assert.assertEquals
import org.junit.Test

/** Every text colour can be read on every page, whatever look the user puts together. */
class PaletteContrastTest {
    private val tints = listOf(null, 0xFF2563EB, 0xFFDC2626, 0xFF16A34A, 0xFFFACC15, 0xFF000000, 0xFFFFFFFF)
        .map { it?.let(::Color) }
    private val accents = listOf(null, Color(0xFF101010), Color(0xFFF5F5F5), Color(0xFF808080), Color(0xFFFFFF00))

    private fun unreadable(colors: ELFTraceColors): List<String> {
        val pairs = colors.textColors.flatMap { (name, color) -> colors.pages.map { Triple(name, color, it) } } +
            Triple("onPrimary", colors.onPrimary, colors.primary) +
            Triple("changedReg on its fill", colors.changedReg, colors.changedRegBg.compositeOver(colors.card))
        return pairs.filter { (_, color, page) -> contrast(color, page) < SMALL_TEXT_CONTRAST }.map { it.first }
    }

    @Test
    fun `text is readable in every theme with every accent and tint`() {
        val looks = ThemeMode.entries.flatMap { mode ->
            AccentPreset.entries.flatMap { accent ->
                accents.flatMap { custom ->
                    tints.flatMap { tint ->
                        listOf(true, false).map { dark ->
                            "$mode dark=$dark $accent $custom $tint" to themeColors(mode, dark, accent, custom, tint)
                        }
                    }
                }
            }
        }
        val bad = looks.flatMap { (look, colors) -> unreadable(colors).map { "$look: $it" } }
        assertEquals("${bad.size} unreadable", emptyList<String>(), bad.take(10))
    }

    @Test
    fun `contrast follows the accessibility guidelines' scale`() {
        assertEquals(21f, contrast(Color.White, Color.Black), 0.01f)
        assertEquals(1f, contrast(Color.Red, Color.Red), 0.001f)
    }
}
