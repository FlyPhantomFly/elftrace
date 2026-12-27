package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.screens.LayoutRow
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The binary-layout rows are drawn, not boxed: this box has no emulator, so
 * these are the checks that the flat rows actually land on screen with the
 * colours the theme asks for.
 *
 * PNGs land in `app/build/reports/screenshots/` for eyeballing.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class BinaryLayoutRowsTest {

    @get:Rule
    val compose = createComposeRule()

    @Composable
    private fun Rows() {
        LayoutRow(
            name = "PT_LOAD",
            offset = "0x0",
            size = "0x1a4b0 B",
            flags = "R-X",
            isExec = true,
            onClickLabel = "Open segment code",
            onClick = {}
        )
        LayoutRow(
            name = ".comment",
            offset = "0x0",
            size = "0x0 B",
            flags = "R--",
            isExec = false,
            onClickLabel = "Open section",
            onClick = null
        )
    }

    /** Offset left, size right: two columns on one line, no dot between them. */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun sizeSitsInItsOwnColumn() {
        render {
            Surface(color = DarkThemeColors.bg) {
                Column(Modifier.fillMaxWidth().padding(16.dp)) { Rows() }
            }
        }
        val first = compose.onAllNodesWithText("PT_LOAD").onFirst()
        val offset = compose.onAllNodesWithText("0x0", useUnmergedTree = true).onFirst()
            .fetchSemanticsNode().boundsInRoot
        val size = compose.onAllNodesWithText("0x1a4b0 B", useUnmergedTree = true)
            .onFirst().fetchSemanticsNode().boundsInRoot
        assertEquals("offset and size share a line", offset.top, size.top, 2f)
        assertTrue("the size is right of the offset", size.left > offset.right)
        assertTrue("the row exists", first.fetchSemanticsNode().size.height > 0)
        snapshot("binary-layout-phone")
    }

    /** Rows are flat: the page background reaches the row, and no hairline divides them. */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun rowsStayFlatOnThePage() {
        render {
            Surface(color = DarkThemeColors.bg) {
                Column(Modifier.fillMaxWidth().padding(16.dp)) { Rows() }
            }
        }
        val first = compose.onNodeWithText("PT_LOAD").fetchSemanticsNode().boundsInRoot
        val last = compose.onNodeWithText(".comment").fetchSemanticsNode().boundsInRoot
        assertTrue("rows overlap", last.top >= first.bottom)

        val shot = compose.onRoot().captureToImage().asAndroidBitmap()
        val bg = DarkThemeColors.bg.toArgb()
        val border = DarkThemeColors.border.toArgb()
        val card = DarkThemeColors.card.toArgb()
        // Left of the name column there is page, not a card fill.
        assertEquals(bg, shot.getPixel(6, first.top.toInt() + 4))

        // Flat rows: nothing paints the old card fill, and no hairline is drawn
        // between them — the list reads like the symbol list in Files.
        var cardPixels = 0
        var dividerPixels = 0
        for (y in 0 until shot.height) {
            val px = shot.getPixel(shot.width / 2, y)
            if (px == card) cardPixels++
            if (px == border && y > first.top && y < last.bottom) dividerPixels++
        }
        assertEquals("rows must not paint a card fill any more", 0, cardPixels)
        assertEquals("rows carry no divider", 0, dividerPixels)
    }

    private fun render(dark: Boolean = true, content: @Composable () -> Unit) {
        compose.setContent { ELFTraceTheme(darkTheme = dark) { content() } }
        compose.waitForIdle()
        compose.mainClock.advanceTimeBy(400)
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        File(dir, "$name.png").outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }
}
