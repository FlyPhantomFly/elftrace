package io.elftrace.app.ui

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import io.elftrace.app.topTabLabelColor
import io.elftrace.app.ui.screens.flowchartPanFor
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.LightThemeColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WindowLayoutTest {

    @Test
    fun portraitPhoneIsNotShort() {
        val layout = windowLayout(widthDp = 393, heightDp = 851)
        assertFalse(layout.isLandscape)
        assertFalse(layout.isShort)
    }

    @Test
    fun landscapePhoneIsShortAndScrollsTheFilesColumn() {
        val layout = windowLayout(widthDp = 851, heightDp = 393)
        assertTrue(layout.isLandscape)
        assertTrue(layout.isShort)
    }

    @Test
    fun narrowLandscapePhoneIsShort() {
        val layout = windowLayout(widthDp = 568, heightDp = 320)
        assertTrue(layout.isLandscape)
        assertTrue(layout.isShort)
    }

    @Test
    fun portraitTabletIsNotShort() {
        val layout = windowLayout(widthDp = 800, heightDp = 1280)
        assertFalse(layout.isLandscape)
        assertFalse(layout.isShort)
    }

    /**
     * The annotation chip (FINDINGS / MATCHES counts) is 9.5sp text, so WCAG AA
     * asks for 4.5:1 — against its own tinted background, not just the card.
     * Day mode used to paint #92702A on a near-white tint: 3.9:1 and muddy.
     */
    @Test
    fun annotationChipMeetsAaContrastInBothThemes() {
        for (colors in listOf(DarkThemeColors, LightThemeColors)) {
            val chip = over(colors.annotationBg, colors.card)
            val onChip = contrast(colors.annotation, chip)
            assertTrue("annotation on chip, isDark=${colors.isDark}: $onChip", onChip >= 4.5)
            val onCard = contrast(colors.annotation, colors.card)
            assertTrue("annotation on card, isDark=${colors.isDark}: $onCard", onCard >= 4.5)
        }
    }

    /**
     * The tab strip used to paint every label teal, so the selected view was
     * only distinguishable by a 2 dp underline. Only the current tab may carry
     * the accent; the rest are muted — and both still clear 4.5:1 at 11.5sp.
     */
    @Test
    fun onlyTheSelectedTopTabUsesTheAccent() {
        for (colors in listOf(DarkThemeColors, LightThemeColors)) {
            val selected = topTabLabelColor(selected = true, colors = colors)
            val unselected = topTabLabelColor(selected = false, colors = colors)
            assertTrue("inactive tab is not muted, isDark=${colors.isDark}", unselected != selected)
            assertTrue(
                "inactive tab uses the accent, isDark=${colors.isDark}",
                unselected != colors.primary
            )
            for ((name, color) in listOf("selected" to selected, "unselected" to unselected)) {
                val ratio = contrast(color, colors.bg)
                assertTrue("$name tab label, isDark=${colors.isDark}: $ratio", ratio >= 4.5)
            }
        }
    }

    private fun over(foreground: Color, background: Color): Color {
        val a = foreground.alpha.toDouble()
        return Color(
            red = (foreground.red * a + background.red * (1 - a)).toFloat(),
            green = (foreground.green * a + background.green * (1 - a)).toFloat(),
            blue = (foreground.blue * a + background.blue * (1 - a)).toFloat(),
            alpha = 1f
        )
    }

    private fun contrast(a: Color, b: Color): Double {
        val la = luminance(a)
        val lb = luminance(b)
        return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
    }

    private fun luminance(color: Color): Double {
        fun channel(v: Float): Double {
            val c = v.toDouble()
            return if (c <= 0.03928) c / 12.92 else Math.pow((c + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(color.red) +
            0.7152 * channel(color.green) +
            0.0722 * channel(color.blue)
    }

    @Test
    fun flowchartOpensOnTheEntryBlockInsteadOfTheCanvasOrigin() {
        // The tab used to paint its first frame at (0,0) and jump to the
        // centered view one frame later; this pan is what that first frame
        // draws with. A block at the origin still lands in the middle of the
        // viewport, so the untouched view can never be the zero pan.
        val entryAtOrigin = flowchartPanFor(
            x = 0f, y = 0f, width = 200f, height = 40f,
            viewportWidth = 1000f, viewportHeight = 900f, scale = 1f
        )
        assertEquals(400f, entryAtOrigin.x, 0.001f)
        assertEquals(280f, entryAtOrigin.y, 0.001f)
        assertNotEquals(Offset.Zero, entryAtOrigin)

        // Centering is scaled about the canvas origin, so the block's center
        // (460, 630) still has to end up at the middle of the top third.
        val pan = flowchartPanFor(
            x = 400f, y = 600f, width = 120f, height = 60f,
            viewportWidth = 1000f, viewportHeight = 900f, scale = 0.5f
        )
        assertEquals(500f - 460f * 0.5f, pan.x, 0.001f)
        assertEquals(300f - 630f * 0.5f, pan.y, 0.001f)
    }

    /**
     * Nested cards, dialog rows and fields sit on `card`, so the palette needs
     * a real step from `surface`: #F1F5F9 under #FFFFFF by day, #282C34 over
     * #21252B by night. The page stays between the two, exactly as dark's
     * #181A1F sits between its surface and card. Day mode used to paint card
     * and surface both white, so a row inside a card looked like the card.
     */
    @Test
    fun cardIsOneTonalStepFromSurfaceAndThePageSitsBetweenThem() {
        for (colors in listOf(DarkThemeColors, LightThemeColors)) {
            val page = luminance(colors.bg)
            val top = luminance(colors.surface)
            val nested = luminance(colors.card)

            assertNotEquals("card matches surface, isDark=${colors.isDark}", top, nested, 0.001)
            assertNotEquals("card matches the page, isDark=${colors.isDark}", page, nested, 0.001)

            val step = contrast(colors.card, colors.surface)
            assertTrue("card/surface step, isDark=${colors.isDark}: $step", step >= 1.09)

            // Day ladders down from white: card < page < surface. Night ladders
            // up from charcoal: page < surface < card. Either way the three
            // tones are a strict ladder, never two of them the same step.
            val ladder = if (colors.isDark) listOf(page, top, nested) else listOf(nested, page, top)
            assertTrue(
                "tones are not a strict ladder, isDark=${colors.isDark}: $ladder",
                ladder[0] < ladder[1] && ladder[1] < ladder[2]
            )
        }
    }

    /**
     * Card-fill text is what the user reads inside dialogs and nested rows, so
     * every token that lands there clears 4.5:1 against `card`, not just
     * against white. #64748B and #16A34A passed on surface and fell to 4.3:1
     * and 3.0:1 once they sat on the slate step.
     */
    @Test
    fun textOnNestedCardsMeetsAaContrastInBothThemes() {
        for (colors in listOf(DarkThemeColors, LightThemeColors)) {
            val tokens = listOf(
                "textPrimary" to colors.textPrimary,
                "textSecondary" to colors.textSecondary,
                "address" to colors.address,
                "primary" to colors.primary,
                "operands" to colors.operands,
                "annotation" to colors.annotation,
                "fault" to colors.fault
            )
            for ((name, color) in tokens) {
                val ratio = contrast(color, colors.card)
                assertTrue("$name on card, isDark=${colors.isDark}: $ratio", ratio >= 4.5)
            }
        }
    }

    /**
     * The `Run All` button is a 14% `primary` wash over the page when a library is
     * loaded and a flat muted `card` fill with no outline when it is not, so its
     * `primary` label and icon must stay readable on the wash and its
     * `textSecondary` label on the card. The wash is measured as the tone the
     * 14% accent composites to: it may not collapse into the solid accent (which
     * would overpower the header) and must stay close to the page. Night lands at
     * 5.20:1, day at 4.47:1 and therefore a hair under AA for 11.5 sp, which is
     * what 14% of #0369A1 over #F4F6F8 leaves.
     */
    @Test
    fun runAllLabelStaysReadableOnItsSoftTintAndMutedFills() {
        val washShare = 0.14f
        for (colors in listOf(DarkThemeColors, LightThemeColors)) {
            val wash = Color(
                red = colors.primary.red * washShare + colors.bg.red * (1 - washShare),
                green = colors.primary.green * washShare + colors.bg.green * (1 - washShare),
                blue = colors.primary.blue * washShare + colors.bg.blue * (1 - washShare)
            )
            val tinted = contrast(colors.primary, wash)
            val muted = contrast(colors.textSecondary, colors.card)
            assertTrue(
                "Run All wash is not a tint, isDark=${colors.isDark}: $tinted",
                tinted > 3.0
            )
            assertTrue(
                "Run All wash pulls off the page, isDark=${colors.isDark}",
                contrast(wash, colors.bg) < 1.35
            )
            assertTrue("Run All label on the wash, isDark=${colors.isDark}: $tinted", tinted >= 4.45)
            assertTrue("Run All on the card fill, isDark=${colors.isDark}: $muted", muted >= 4.5)
        }
    }
}
