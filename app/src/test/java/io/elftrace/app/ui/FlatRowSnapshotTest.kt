package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.BottomNavBar
import io.elftrace.app.ELFTraceTopTabBar
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.viewmodel.Screen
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
 * Renders the flat list row on the JVM at phone and wide widths.
 *
 * The tab bar, Files symbol list, Strings list and Emulate functions all draw
 * through [FlatRow], and this box has no KVM for an emulator, so this is the
 * only check that the row lays out with real pixels. PNGs land in
 * `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
// API 37 draws to a real surface in Robolectric 4.18, and a copied frame can
// still be the blank window; the API 36 renderer draws it into the bitmap.
@Config(sdk = [36])
class FlatRowSnapshotTest {

    @get:Rule
    val compose = createComposeRule()

    private fun content() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)) {
                        FlatRow(onClick = {}, onClickLabel = "Open JNI_OnLoad") {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    text = "JNI_OnLoad",
                                    color = DarkThemeColors.primary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = "0x0001A2C4  ·  168 B",
                                    color = DarkThemeColors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        FlatRow(selected = true, onClick = {}) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    text = "sub_1A2C4",
                                    color = DarkThemeColors.primary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = "0x0001A2C4  ·  44 bytes",
                                    color = DarkThemeColors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        FlatRow(onClick = {}) {
                            Text(
                                text = "Java_com_example_lib_NativeBridge_dispatchWithRetries",
                                color = DarkThemeColors.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun rows_phone() {
        content()
        compose.onNodeWithText("JNI_OnLoad").assertIsDisplayed()
        compose.onNodeWithText("sub_1A2C4").assertIsDisplayed()
        snapshot("flat-rows-phone")
    }

    @Test
    @Config(qualifiers = "w800dp-h600dp-xhdpi")
    fun rows_wide() {
        content()
        compose.onNodeWithText("JNI_OnLoad").assertIsDisplayed()
        snapshot("flat-rows-wide")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun bottom_nav_is_flat_and_edge_to_edge() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth()) {
                        Spacer(Modifier.height(40.dp))
                        BottomNavBar(currentScreen = Screen.Files, onNavigate = {}, colors = DarkThemeColors)
                    }
                }
            }
        }
        listOf("Files", "Code", "Analysis", "Plugins")
            .forEach { compose.onNodeWithText(it).assertIsDisplayed() }
        snapshot("bottom-nav-phone")
    }

    /**
     * A Hermes bundle has no plugin surface, so the bar drops `Plugins` and
     * stays at three destinations rather than offering a tab that would open
     * an ELF-only screen.
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun bottom_nav_drops_plugins_while_a_bundle_is_open() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth()) {
                        BottomNavBar(
                            currentScreen = Screen.Files,
                            onNavigate = {},
                            colors = DarkThemeColors,
                            hidePlugins = true
                        )
                    }
                }
            }
        }
        listOf("Files", "Code", "Analysis")
            .forEach { compose.onNodeWithText(it).assertIsDisplayed() }
        compose.onNodeWithText("Plugins").assertDoesNotExist()
    }

    /**
     * The bar has to size its own row, pad for the system navigation inset and
     * sit flat on the page background — no elevated tint, no hairline above it.
     * The parent here is deliberately a different color ([DarkThemeColors.card])
     * so "the bar paints bg" and "no divider line across it" are both real
     * assertions rather than comparisons with the window behind it.
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun bottom_nav_labels_fit_inside_the_bar() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.card) {
                    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.Bottom) {
                        BottomNavBar(currentScreen = Screen.Code, onNavigate = {}, colors = DarkThemeColors)
                    }
                }
            }
        }
        val window = compose.onRoot().getUnclippedBoundsInRoot()
        var previousLeft = window.left - 1.dp
        var barTop = window.bottom
        listOf("Files", "Code", "Analysis", "Plugins").forEach { label ->
            val item = compose.onNodeWithText(label).getUnclippedBoundsInRoot()
            val text = compose.onNodeWithText(label, useUnmergedTree = true).getUnclippedBoundsInRoot()
            assertTrue("$label starts above its item ($text vs $item)", text.top >= item.top)
            assertTrue("$label is clipped by the bar ($text vs $item)", text.bottom <= item.bottom)
            assertTrue("$label runs off the window ($item vs $window)", item.bottom <= window.bottom)
            assertTrue("$label is out of order", item.left > previousLeft)
            previousLeft = item.left
            barTop = minOf(barTop, item.top)
        }
        assertEquals(
            "bar content height",
            64f,
            (window.bottom - barTop).value,
            0.5f
        )

        val density = compose.density.density
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        val x = (((window.left + window.right).value / 2f) * density).toInt()
        val bottomPx = (window.bottom.value * density).toInt()
        assertEquals("bar paints the page background", DarkThemeColors.bg, Color(bitmap.getPixel(x, bottomPx - 2)))
        assertEquals("bar paints the page background", DarkThemeColors.bg, Color(bitmap.getPixel(x, bottomPx - 40)))
        // Above the bar is the parent's card color, with no hairline in between.
        val cardPx = (barTop.value * density).toInt() - 2
        assertEquals("nothing separates the bar from the content", DarkThemeColors.card, Color(bitmap.getPixel(x, cardPx)))
        snapshot("bottom-nav-labels")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun top_tabs_phone() {
        compose.setContent {
            ELFTraceTheme {
                // The parent is a different color so "the strip paints bg" and
                // "no hairline closes it" are checked against something real.
                Surface(color = DarkThemeColors.card) {
                    Column(Modifier.fillMaxWidth()) {
                        ELFTraceTopTabBar(
                            selectedTabIndex = 0,
                            tabs = listOf("Disasm", "Decompile", "Flowchart", "Hex"),
                            onTabSelected = {}
                        )
                        Spacer(Modifier.fillMaxWidth().height(24.dp))
                    }
                }
            }
        }
        val bar = compose.onNodeWithText("Disasm").getUnclippedBoundsInRoot()
        assertEquals("tab strip height", 44f, (bar.bottom - bar.top).value, 0.5f)

        val density = compose.density.density
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        // 8 dp in from the left: inside the selected "Disasm" tab, left of its
        // glyphs, so an indicator bar under it would land right here.
        val x = (8f * density).toInt()
        val barBottomPx = (bar.bottom.value * density).toInt()
        assertEquals("strip paints the page background", DarkThemeColors.bg, Color(bitmap.getPixel(x, barBottomPx - 3)))
        // No 1 dp border row where the hairline used to sit: the strip ends and
        // the content background starts immediately.
        (barBottomPx - 1..barBottomPx + 5).forEach { y ->
            assertTrue(
                "hairline at y=$y",
                Color(bitmap.getPixel(x, y)) != DarkThemeColors.border
            )
        }
        assertEquals(
            "content resumes right under the strip", DarkThemeColors.card,
            Color(
                bitmap.getPixel(
                    x,
                    barBottomPx + 8
                )
            )
        )
        // The selected tab is marked by its color alone: no accent bar under it.
        val stripTopPx = maxOf(0, (bar.top.value * density).toInt() - 8)
        (stripTopPx..barBottomPx).forEach { y ->
            assertTrue(
                "underline under the selected tab at y=$y",
                Color(bitmap.getPixel(x, y)) != DarkThemeColors.primary
            )
        }
        snapshot("top-tabs-phone")
    }

    @Test
    @Config(qualifiers = "w800dp-h600dp-xhdpi")
    fun bottom_nav_wide() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.Bottom) {
                        BottomNavBar(currentScreen = Screen.Analysis, onNavigate = {}, colors = DarkThemeColors)
                    }
                }
            }
        }
        listOf("Files", "Code", "Analysis", "Plugins")
            .forEach { compose.onNodeWithText(it).assertIsDisplayed() }
        snapshot("bottom-nav-wide")
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
