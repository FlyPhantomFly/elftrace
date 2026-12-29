package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CallSplit
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.EmuMemoryChange
import io.elftrace.app.core.models.EmuTraceStep
import io.elftrace.app.core.models.EmulationReport
import io.elftrace.app.core.models.Instruction
import io.elftrace.app.core.models.PathDecisionPoint
import io.elftrace.app.core.models.PathToOffsetReport
import io.elftrace.app.ui.components.EmulationPanel
import io.elftrace.app.ui.screens.InstructionPatchBar
import io.elftrace.app.ui.screens.InstructionRow
import io.elftrace.app.ui.screens.SheetAction
import io.elftrace.app.ui.screens.SheetActionGrid
import io.elftrace.app.ui.screens.isReturnInstruction
import io.elftrace.app.ui.screens.patchPresetsFor
import io.elftrace.app.ui.theme.AccentPreset
import io.elftrace.app.ui.theme.ChoiceChip
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LightThemeColors
import io.elftrace.app.ui.theme.SheetActionTile
import io.elftrace.app.ui.theme.ThemeMode
import io.elftrace.app.ui.theme.themeColors
import java.io.File
import kotlin.math.abs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the decoded-instruction row on the JVM at phone and wide widths.
 *
 * The row is where the annotation colour rule is visible: the note under an
 * instruction must wrap inside the screen instead of pushing the payload wide,
 * and it must come from the theme so light mode gets the bronze variant. This
 * box has no KVM, so these renders plus their saved PNGs are the only layout
 * evidence. PNGs land in `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class InstructionRowSnapshotTest {

    @get:Rule
    val compose = createComposeRule()

    private val longNote = "-> \"Java_com_example_lib_NativeBridge_dispatchWithRetries\""

    private val rows = listOf(
        Instruction(0x1A2C4, listOf(0xFD, 0x7B, 0xBF, 0xA9), "stp", "x29, x30, [sp, #-16]!"),
        Instruction(0x1A2C8, listOf(0x91, 0x00, 0x04, 0x91), "add", "x1, x4, #0x100", "-> \"login\""),
        Instruction(0x1A2CC, listOf(0x0C, 0x00, 0x00, 0x94), "bl", "#0x1A6FC", longNote)
    )

    private fun content(dark: Boolean) {
        compose.setContent {
            val colors = if (dark) DarkThemeColors else LightThemeColors
            var selected by remember { mutableStateOf(0x1A2C4L) }
            ELFTraceTheme(darkTheme = dark) {
                Surface(color = colors.bg) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 8.dp)) {
                        rows.forEach { ins ->
                            InstructionRow(
                                ins = ins,
                                isCurrent = selected == ins.address,
                                onClick = { selected = ins.address }
                            )
                        }
                    }
                }
            }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun row_phone_annotation_wraps_inside_screen() {
        content(dark = true)
        compose.onNodeWithText("stp").assertIsDisplayed()
        compose.onNodeWithText("-> \"login\"").assertIsDisplayed()
        compose.onNodeWithText(longNote).assertIsDisplayed()

        val right = compose.onNodeWithText(longNote).getUnclippedBoundsInRoot().right
        assertTrue("annotation must not run past the 360 dp screen, right=$right", right <= 360.dp)
        snapshot("instruction-row-phone")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun row_phone_tap_selects() {
        content(dark = true)
        compose.onNodeWithText("-> \"login\"").assertIsDisplayed()
        compose.onNodeWithText("add").performClick()
        compose.onNodeWithText("bl").assertIsDisplayed()
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun row_phone_light_theme() {
        content(dark = false)
        compose.onNodeWithText(longNote).assertIsDisplayed()
        val right = compose.onNodeWithText(longNote).getUnclippedBoundsInRoot().right
        assertTrue("annotation must not run past the 360 dp screen, right=$right", right <= 360.dp)
        snapshot("instruction-row-phone-light")
    }

    @Test
    @Config(qualifiers = "w800dp-h600dp-xhdpi")
    fun row_wide() {
        content(dark = true)
        compose.onNodeWithText("0x0001A2C4").assertIsDisplayed()
        compose.onNodeWithText(longNote).assertIsDisplayed()
        snapshot("instruction-row-wide")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun sheet_controls_fit_phone() {
        val actions = listOf(
            "Find XREFs" to Icons.Default.AccountTree,
            "Assemble" to Icons.Default.Build,
            "Propagate" to Icons.Default.CallSplit,
            "Rename" to Icons.Default.Edit,
            "Frida" to Icons.Default.Bolt
        )
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 10.dp)) {
                        InstructionPatchBar(
                            presets = patchPresetsFor(isReturnInstruction("ret", "")),
                            onPatch = { _, _ -> }
                        )
                        Spacer(Modifier.height(6.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            actions.chunked(2).forEach { rowActions ->
                                Row(
                                    Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    rowActions.forEach { (label, icon) ->
                                        SheetActionTile(label, icon, {}, Modifier.weight(1f))
                                    }
                                    repeat(2 - rowActions.size) { Spacer(Modifier.weight(1f)) }
                                }
                            }
                        }
                    }
                }
            }
        }
        listOf("NOP", "False", "True", "Void", "Find XREFs", "Assemble", "Propagate", "Rename", "Frida")
            .forEach { compose.onNodeWithText(it).assertIsDisplayed() }

        val bar = compose.onNodeWithText("NOP").getUnclippedBoundsInRoot()
        val barHeight = bar.bottom - bar.top
        assertTrue("the patch row stays a single compact bar, height=$barHeight", barHeight <= 44.dp)
        val lastTile = compose.onNodeWithText("Propagate").getUnclippedBoundsInRoot()
        assertTrue("tile labels must stay inside 360 dp, right=${lastTile.right}", lastTile.right <= 344.dp)
        snapshot("instruction-sheet-phone")
    }

    /**
     * The four patch presets are four separate 9 dp semi-boxes with a 6 dp
     * gutter, not segments of one joined bar: each must keep its own 38 dp
     * height and never share an edge with its neighbour.
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun patch_presets_are_four_separate_boxes() {
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg) {
                    InstructionPatchBar(
                        presets = patchPresetsFor(isReturnInstruction("ret", "")),
                        onPatch = { _, _ -> },
                        modifier = Modifier.padding(horizontal = 18.dp, vertical = 10.dp)
                    )
                }
            }
        }
        val bounds = listOf("NOP", "False", "True", "Void").map {
            compose.onNodeWithTag("patch-$it").getUnclippedBoundsInRoot()
        }
        bounds.forEach { box ->
            assertEquals(
                "each preset is its own 38 dp box, height=${box.bottom - box.top}",
                38f,
                (box.bottom - box.top).value,
                0.5f
            )
        }
        bounds.zipWithNext().forEach { (left, right) ->
            val gap = right.left - left.right
            assertTrue("presets must be separate boxes with a 6 dp gutter, gap=$gap", gap >= 6.dp)
        }
    }

    /**
     * The sheet's Run dialog shares the emulation panel: `Run` must stay a
     * compact semi-box rather than a banner, and once a result lands it drops
     * the `symbol · address` line the disassembly back-bar already shows.
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun emulationRunIsCompactAndResultDropsTheContextLine() {
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg) {
                    EmulationPanel(
                        address = 0x1234,
                        name = "target",
                        emulate = { _, _, done ->
                            done(EmulationReport(function = 0x1234, stop_reason = "error: READ_UNMAPPED"))
                        },
                        showContext = false,
                        modifier = Modifier.padding(18.dp)
                    )
                }
            }
        }
        val run = compose.onNodeWithText("Run").getUnclippedBoundsInRoot()
        val runWidth = run.right - run.left
        assertTrue("Run stays a compact button, width=$runWidth", runWidth <= 200.dp)
        snapshot("emulation-form-phone")

        compose.onNodeWithText("Run").performClick()
        compose.waitForIdle()
        compose.onNodeWithText("Emulation Result").assertIsDisplayed()
        assertEquals(
            "the result does not repeat the back-bar's name and address",
            0,
            compose.onAllNodesWithText("target  ·  0x00001234").fetchSemanticsNodes().size
        )
        val again = compose.onNodeWithText("Run Again").getUnclippedBoundsInRoot()
        assertTrue(
            "Run again shares the compact shape, height=${again.bottom - again.top}",
            again.bottom - again.top <= 44.dp
        )
        snapshot("emulation-panel-phone")
    }

    /**
     * A run's control-flow trace: one flat row per target with its repeat count,
     * a `Show all` toggle past the preview, and a tap that hands the address to
     * the caller so the app can open it in Disasm.
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun traceListsTargetsWithCountsAndOpensOnTap() {
        val trace = listOf(
            EmuTraceStep(address = 0x1000, symbol = "emu_fill", kind = "block", count = 1),
            EmuTraceStep(address = 0x1004, symbol = "emu_fill+0x4", kind = "block", count = 9)
        ) + (0 until 10).map { index ->
            EmuTraceStep(
                address = 0x1100 + index * 4L,
                symbol = "emu_fill+0x${(0x100 + index * 4).toString(16)}",
                kind = "block",
                count = 1
            )
        } + EmuTraceStep(address = 0x3c0, symbol = "memcpy", kind = "call", count = 1)

        var opened: Pair<Long, String?>? = null
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg) {
                    EmulationPanel(
                        address = 0x1000,
                        name = "emu_fill",
                        emulate = { _, _, done ->
                            done(
                                EmulationReport(
                                    function = 0x1000,
                                    returned = true,
                                    stop_reason = "returned",
                                    trace = trace,
                                    trace_dropped = 3
                                )
                            )
                        },
                        showContext = false,
                        onOpenTrace = { address, symbol -> opened = address to symbol },
                        modifier = Modifier.padding(18.dp)
                    )
                }
            }
        }
        compose.onNodeWithText("Run").performClick()
        compose.waitForIdle()

        compose.onNodeWithText("TRACE").assertIsDisplayed()
        compose.onNodeWithText("13 targets").assertIsDisplayed()
        compose.onNodeWithText("×9").assertIsDisplayed()
        assertEquals(
            "the preview shows eight rows before Show all",
            1,
            compose.onAllNodesWithText("Show All 13").fetchSemanticsNodes().size
        )
        assertTrue(
            "rows past the preview stay hidden",
            compose.onAllNodesWithText("memcpy").fetchSemanticsNodes().isEmpty()
        )
        compose.onNodeWithText("Show All 13").performClick()
        compose.waitForIdle()
        compose.onNodeWithText("memcpy").performClick()
        assertEquals(0x3c0L to "memcpy", opened)
        compose.onNodeWithText("3 more not shown (200-entry cap)").assertIsDisplayed()
        snapshot("emulation-trace-phone")
    }

    /** Memory a run changed: text where it reads as text, and a tap into the library. */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun memoryChangesAreReadableAndOpenInTheLibrary() = memoryChanges(dark = true, "emulation-memory")

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi", fontScale = 2f)
    fun memoryChangesFitLargeText() = memoryChanges(dark = false, "emulation-memory-large-light")

    private fun memoryChanges(dark: Boolean, picture: String) {
        fun bytes(text: String) = text.map { it.code }
        val changes = listOf(
            EmuMemoryChange("image", 0x4a10, 26, List(26) { 0x5a + it }, bytes("https://example.com/check\u0000")),
            EmuMemoryChange("mmap", 0x201100000, 4096, List(64) { 0 }, List(64) { it * 3 and 0xff }),
            EmuMemoryChange("heap", 0x700041010, 5, List(5) { 0 }, bytes("end:z")),
            EmuMemoryChange("image", 0x5000, 1, listOf(0), listOf(1))
        )
        var opened: Long? = null
        compose.setContent {
            ELFTraceTheme(darkTheme = dark) {
                Surface(color = if (dark) DarkThemeColors.bg else LightThemeColors.bg) {
                    EmulationPanel(
                        address = 0x1000,
                        name = "decrypt",
                        emulate = { _, _, done ->
                            done(
                                EmulationReport(
                                    function = 0x1000,
                                    returned = true,
                                    stop_reason = "returned",
                                    memory_changes = changes,
                                    memory_dropped = 2
                                )
                            )
                        },
                        showContext = false,
                        onOpenTrace = { address, _ -> opened = address },
                        modifier = Modifier.padding(18.dp)
                    )
                }
            }
        }
        compose.onNodeWithText("Run").performClick()
        compose.waitForIdle()
        compose.onNodeWithText("6 ranges").assertExists()
        compose.onNodeWithText("\"end:z\"").assertExists()
        compose.onNodeWithText("new memory · 4,096 bytes").assertExists()
        snapshot(picture)
        compose.onNodeWithText("0x00004A10").performClick()
        assertEquals(0x4a10L, opened)
        opened = null
        compose.onNodeWithText("0x700041010").performClick()
        assertEquals("memory outside the library has no code to open", null, opened)
        compose.onNodeWithText("Show All 4").performClick()
        compose.onNodeWithText("0x00005000").assertExists()
    }

    /**
     * The Disasm dialog bounds the panel's height: once a full TRACE is expanded
     * the middle scrolls and the `Close / Run again` row must stay inside the
     * dialog instead of sinking below the fold.
     */
    @Test
    @Config(qualifiers = "w360dp-h640dp-xhdpi")
    fun pinnedChromeKeepsFooterInsideTheBoundedDialog() {
        val trace = (0 until 40).map { index ->
            EmuTraceStep(
                address = 0x2000 + index * 4L,
                symbol = "trace_target_$index",
                kind = "block",
                count = 1
            )
        }
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg, modifier = Modifier.height(360.dp)) {
                    EmulationPanel(
                        address = 0x1000,
                        name = "emu_fill",
                        emulate = { _, _, done ->
                            done(
                                EmulationReport(
                                    function = 0x1000,
                                    returned = true,
                                    stop_reason = "returned",
                                    trace = trace
                                )
                            )
                        },
                        onClose = {},
                        showContext = false,
                        pinnedChrome = true
                    )
                }
            }
        }
        compose.onNodeWithText("Run").performClick()
        compose.waitForIdle()
        compose.onNodeWithText("Show All 40").performClick()
        compose.waitForIdle()

        val footer = compose.onNodeWithText("Run Again").getUnclippedBoundsInRoot()
        assertTrue(
            "the footer stays inside the 360 dp dialog, bottom=${footer.bottom}",
            footer.bottom <= 360.dp
        )
        compose.onNodeWithText("trace_target_39").performScrollTo()
        compose.waitForIdle()
        assertEquals(
            "scrolling the trace leaves the pinned footer where it was",
            footer.bottom,
            compose.onNodeWithText("Run Again").getUnclippedBoundsInRoot().bottom
        )
        compose.onNodeWithText("Emulation Result").assertIsDisplayed()
        compose.onNodeWithText("Close").assertIsDisplayed()
        snapshot("emulation-result-pinned-chrome")
    }

    /**
     * The Emulate Function form shares the pinned chrome: a long PATH list
     * scrolls between the fixed title and the fixed `Cancel | Run` row, and the
     * PATH header draws its arrow as a vector icon, so no font has to supply
     * U+2192 or a text arrow.
     */
    @Test
    @Config(qualifiers = "w360dp-h640dp-xhdpi")
    fun emulateFormPinsChromeAboveALongPathList() {
        val points = (0 until 30).map { index ->
            PathDecisionPoint(
                address = 0x1000 + index * 4L,
                instruction = "cmp w8, #$index; b.ne #0x${(0x6bc98 + index).toString(16)}",
                edge = if (index % 2 == 0) "TRUE" else "FALSE",
                target_address = 0x6bc98
            )
        }
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg, modifier = Modifier.height(420.dp)) {
                    EmulationPanel(
                        address = 0x1000,
                        name = "ExecuteProgram",
                        emulate = { _, _, done ->
                            done(EmulationReport(function = 0x1000, stop_reason = "returned"))
                        },
                        onClose = {},
                        pathToOffset = { _, done ->
                            done(
                                PathToOffsetReport(
                                    target_address = 0x6bc98,
                                    function_address = 0x1000,
                                    function_name = "ExecuteProgram",
                                    function_offset = 0xe0,
                                    decision_points = points
                                )
                            )
                        },
                        showContext = false,
                        pinnedChrome = true
                    )
                }
            }
        }
        compose.onNodeWithText("Offset").performTextInput("0x6bc98")
        compose.onNodeWithText("Path").performClick()
        compose.waitForIdle()

        compose.onNodeWithText("Emulate Function").assertIsDisplayed()
        val cancelBefore = compose.onNodeWithText("Cancel").getUnclippedBoundsInRoot()
        assertTrue(
            "Cancel stays inside the 420 dp dialog, bottom=${cancelBefore.bottom}",
            cancelBefore.bottom <= 420.dp
        )
        assertTrue(
            "the PATH header uses a vector arrow, not U+2192",
            compose.onAllNodesWithText("→", substring = true).fetchSemanticsNodes().isEmpty()
        )
        assertTrue(
            "the PATH header no longer spells the arrow as text",
            compose.onAllNodesWithText("->", substring = true).fetchSemanticsNodes().isEmpty()
        )
        compose.onNodeWithText("0x0006BC98").assertExists()
        compose.onNodeWithText("PATH", substring = true).assertExists()
        compose.onNodeWithText("PATH", substring = true).performScrollTo()
        compose.waitForIdle()
        snapshot("emulation-form-path-header")

        compose.onNodeWithText(points.last().instruction).performScrollTo()
        compose.waitForIdle()
        assertEquals(
            "scrolling the PATH list leaves the pinned footer where it was",
            cancelBefore.bottom,
            compose.onNodeWithText("Cancel").getUnclippedBoundsInRoot().bottom
        )
        compose.onNodeWithText("Emulate Function").assertIsDisplayed()
        snapshot("emulation-form-pinned-chrome")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun action_grid_packs_six_tiles_into_two_rows() {
        val actions = listOf("Jump", "Find XREFs", "Assemble", "Rename", "Propagate", "Frida")
            .map { SheetAction(it, Icons.Default.PlayArrow) {} }
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.width(284.dp)) {
                        SheetActionGrid(actions, columns = 3)
                    }
                }
            }
        }
        actions.forEach { compose.onNodeWithText(it.label).assertIsDisplayed() }

        val jump = compose.onNodeWithText("Jump").getUnclippedBoundsInRoot()
        val xrefs = compose.onNodeWithText("Find XREFs").getUnclippedBoundsInRoot()
        val assemble = compose.onNodeWithText("Assemble").getUnclippedBoundsInRoot()
        val rename = compose.onNodeWithText("Rename").getUnclippedBoundsInRoot()
        val propagate = compose.onNodeWithText("Propagate").getUnclippedBoundsInRoot()
        val frida = compose.onNodeWithText("Frida").getUnclippedBoundsInRoot()

        listOf(jump, xrefs, assemble).forEach {
            assertTrue("row 1 tops must align, top=${it.top}", abs(it.top.value - jump.top.value) <= 0.5f)
        }
        listOf(rename, propagate, frida).forEach {
            assertTrue("row 2 tops must align, top=${it.top.value}", abs(it.top.value - rename.top.value) <= 0.5f)
        }
        assertTrue("row 2 starts below row 1, ${rename.top} vs ${jump.bottom}", rename.top >= jump.bottom)
        listOf(jump, xrefs, assemble, rename, propagate, frida).forEach {
            assertTrue("tile label stays inside 284 dp, right=${it.right}", it.right <= 284.5.dp)
        }
        snapshot("instruction-actions-grid")
    }

    /**
     * Filter chips are border + text only: selection shows as the accent border
     * and accent label over whatever sits behind the chip, never a tinted fill
     * (the Files / Strings / Rhai Editor rule).
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun selected_filter_chip_is_outline_only() {
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(color = DarkThemeColors.bg) {
                    Row(Modifier.padding(12.dp)) {
                        ChoiceChip(label = "All", selected = true, onClick = {})
                    }
                }
            }
        }
        val bitmap = compose.onNodeWithText("All").captureToImage().asAndroidBitmap()
        val border = bitmap.getPixel(bitmap.width / 2, 1)
        val inner = bitmap.getPixel(bitmap.width / 2, 8)

        fun channelDelta(a: Int, b: Int) = maxOf(
            abs(android.graphics.Color.red(a) - android.graphics.Color.red(b)),
            abs(android.graphics.Color.green(a) - android.graphics.Color.green(b)),
            abs(android.graphics.Color.blue(a) - android.graphics.Color.blue(b))
        )

        assertTrue(
            "selected chip border is the accent, got #${Integer.toHexString(border)}",
            channelDelta(border, themeColors(ThemeMode.Dark, true, AccentPreset.Teal, null, null).primary.toArgb()) <= 24
        )
        assertTrue(
            "selected chip keeps the surface showing through, got #${Integer.toHexString(inner)}",
            channelDelta(inner, DarkThemeColors.bg.toArgb()) <= 24
        )
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
