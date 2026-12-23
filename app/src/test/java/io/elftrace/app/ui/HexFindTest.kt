package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.screens.HermesEditsLine
import io.elftrace.app.ui.screens.HexFindBar
import io.elftrace.app.ui.screens.HexFindOptions
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.ByteSearchState
import io.elftrace.app.viewmodel.HermesEditCount
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The Hex tab's search bar and options, and the line about a bundle's edits. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-xhdpi")
class HexFindTest {
    @get:Rule val compose = createComposeRule()

    private val pressed = mutableListOf<Any>()
    private val found = ByteSearchState("ff 03 ?? d1", matches = listOf(1, 2, 3), index = 1)

    private fun show(dark: Boolean, fontScale: Float = 1f, content: @Composable () -> Unit) = compose.setContent {
        val density = LocalDensity.current
        CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
            ELFTraceTheme(darkTheme = dark) {
                Surface {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) { content() }
                }
            }
        }
    }

    private fun shot(name: String) {
        val file = File("build/reports/screenshots/$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Composable
    private fun Everything() {
        HexFindBar(found, { pressed += it }, { pressed += "close" })
        HexFindBar(found.copy(query = "x", matches = List(1000) { it.toLong() }, index = 998, truncated = true), {}, {})
        HexFindOptions(ByteSearchState(problem = "Not in this library"), text = false) { pressed += it }
        HexFindOptions(ByteSearchState(searching = true), text = true) {}
        HermesEditsLine(HermesEditCount(3), enabled = true) { pressed += "undo" }
        HermesEditsLine(HermesEditCount(1, unsaved = 1), enabled = false) {}
    }

    @Test
    fun `the bar steps and closes`() {
        show(dark = true) { Everything() }
        shot("hex_find_dark")
        compose.onNodeWithText("2 of 3").assertIsDisplayed()
        compose.onNodeWithText("999 of 1000+").assertIsDisplayed()
        compose.onNodeWithText("3 edits in this bundle").assertIsDisplayed()
        compose.onNodeWithText("1 too large to be kept. Export the bundle before you close it.").assertIsDisplayed()
    }

    @Test
    fun `large text keeps everything readable`() {
        show(dark = false, fontScale = 2f) { Everything() }
        shot("hex_find_light_200")
        compose.onNodeWithText("999 of 1000+").assertIsDisplayed()
    }

    @Test
    fun `every control reports`() {
        show(dark = true) {
            HexFindBar(found, { pressed += it }, { pressed += "close" })
            HexFindOptions(ByteSearchState(), text = false) { pressed += it }
            HermesEditsLine(HermesEditCount(3), enabled = true) { pressed += "undo" }
        }
        compose.onNodeWithContentDescription("Previous match").performClick()
        compose.onNodeWithContentDescription("Next match").performClick()
        compose.onNodeWithContentDescription("Close the search").performClick()
        compose.onNodeWithText("Text").performClick()
        compose.onNodeWithText("Undo").performClick()
        assertEquals(listOf(-1, 1, "close", true, "undo"), pressed)
    }

    @Test
    fun `one match has nowhere to step, and no edits need no line`() {
        show(dark = true) {
            HexFindBar(found.copy(matches = listOf(1), index = 0), {}, {})
            HermesEditsLine(HermesEditCount(), enabled = true) {}
        }
        compose.onNodeWithContentDescription("Next match").assertIsNotEnabled()
        compose.onNodeWithText("Undo").assertDoesNotExist()
    }
}
