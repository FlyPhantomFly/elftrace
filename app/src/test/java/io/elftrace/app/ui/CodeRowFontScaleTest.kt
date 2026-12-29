package io.elftrace.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.ui.components.CODE_FONT_SCALE_CAP
import io.elftrace.app.ui.components.ClampedCodeFontScale
import io.elftrace.app.ui.screens.HEX_ASCII_RULER
import io.elftrace.app.ui.screens.HEX_BYTES_PER_ROW
import io.elftrace.app.ui.screens.HEX_COLUMN_RULE_ALPHA
import io.elftrace.app.ui.screens.HEX_MID_RULE_ALPHA
import io.elftrace.app.ui.screens.HEX_MID_RULE_CELL_TAG
import io.elftrace.app.ui.screens.HEX_RULER
import io.elftrace.app.ui.screens.HEX_TABLE_FONT_SCALE_CAP
import io.elftrace.app.ui.screens.HEX_TABLE_FONT_SIZE
import io.elftrace.app.ui.screens.HermesCodeActionRow
import io.elftrace.app.ui.screens.HermesHexRowView
import io.elftrace.app.ui.screens.HexByteCells
import io.elftrace.app.ui.screens.HexColumnHeader
import io.elftrace.app.ui.screens.HexRowLayout
import io.elftrace.app.ui.screens.HexTable
import io.elftrace.app.ui.screens.hexRows
import io.elftrace.app.ui.screens.rememberHexTableMetrics
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LightThemeColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The Code tab at an enlarged system font: the three document actions must stay
 * on one row without losing their labels, and the monospace lists must not scale
 * past the width their fixed columns were measured for.
 *
 * `NATIVE` graphics are required, not cosmetic: under Robolectric's legacy
 * canvas every glyph measures 1 px, so no label would ever overflow and the row
 * assertions would pass on the old wrapping layout too.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class CodeRowFontScaleTest {

    @get:Rule
    val compose = createComposeRule()

    private val labels = listOf("Edit HASM", "Patch String", "Export")

    @Test
    fun code_actions_stay_on_one_row_when_the_system_font_grows() {
        var fontScale by mutableFloatStateOf(1f)
        var pxPerDp by mutableFloatStateOf(2f)
        compose.setContent {
            val density = LocalDensity.current
            pxPerDp = density.density
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme {
                    Surface(color = DarkThemeColors.bg) {
                        Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
                            HermesCodeActionRow(
                                canEdit = true,
                                busy = false,
                                onEdit = {},
                                onPatchString = {},
                                onExport = {}
                            )
                        }
                    }
                }
            }
        }

        for (scale in listOf(1f, 1.3f, 1.5f)) {
            compose.runOnUiThread { fontScale = scale }
            compose.waitForIdle()

            val tops = labels.map { compose.onNodeWithText(it).fetchSemanticsNode().boundsInRoot.top }
            assertEquals(
                "fontScale $scale wrapped the action row: tops $tops",
                1,
                tops.distinct().size
            )

            // The chip drops its icon above the cap and narrows its padding, so
            // the widest label still has room. A label laid out at exactly its
            // available width is one that ellipsized.
            val chipPadding = if (scale > CODE_FONT_SCALE_CAP) 4f else 8f
            labels.forEach { label ->
                compose.onNodeWithText(label).assertIsDisplayed()
                val chip = compose.onNodeWithText(label).fetchSemanticsNode().boundsInRoot
                val text = compose.onNodeWithText(label, useUnmergedTree = true)
                    .fetchSemanticsNode().boundsInRoot
                val room = chip.width - 2 * chipPadding * pxPerDp
                assertTrue(
                    "$label needs ${text.width}px of ${room}px at fontScale $scale",
                    text.width < room
                )
            }
        }
    }

    @Test
    fun code_lists_cap_the_system_font_scale() {
        var fontScale by mutableFloatStateOf(1.3f)
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ClampedCodeFontScale {
                    Text("code=${LocalDensity.current.fontScale}")
                }
            }
        }
        compose.onNodeWithText("code=1.15").assertExists()

        // A font under the cap is left alone: the clamp only bites once the
        // columns start to overflow.
        compose.runOnUiThread { fontScale = 1.1f }
        compose.waitForIdle()
        compose.onNodeWithText("code=1.1").assertExists()
    }

    /**
     * At the capped 1.05x font scale one byte cell still fits its share of a 360 dp
     * phone. The offset and ASCII columns are sized to eight characters, the byte
     * column takes the rest split into eight equal cells, and the only overhead is
     * the three 4 dp side paddings and the two 1 dp rules. A sixteen-byte row did
     * not fit.
     */
    @Test
    fun hermes_hex_row_fits_a_phone_at_the_capped_font_scale() {
        val phoneWidth = 360f
        // Three cells with 4 dp each side, plus the two 1 dp column rules.
        val rowOverhead = 3 * 8f + 2f
        var offsetWidth by mutableFloatStateOf(0f)
        var byteWidth by mutableFloatStateOf(0f)
        var asciiWidth by mutableFloatStateOf(0f)
        var sixteenWidth by mutableFloatStateOf(0f)
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, HEX_TABLE_FONT_SCALE_CAP)) {
                val measurer = rememberTextMeasurer()
                val style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = HEX_TABLE_FONT_SIZE)
                val row = hexRows(HermesHexPage(offset = 0, hex = "a5".repeat(32))).first()
                fun measure(text: String) = with(density) {
                    measurer.measure(text, style, softWrap = false).size.width.toDp().value
                }
                offsetWidth = measure("%08X".format(row.address))
                byteWidth = measure("a5")
                asciiWidth = measure(row.ascii.padEnd(HEX_BYTES_PER_ROW))
                // The row shape this test replaced: 16 bytes in the same column.
                sixteenWidth = measure("a5 ".repeat(16).trimEnd())
            }
        }
        compose.waitForIdle()

        val byteRoom = (phoneWidth - offsetWidth - asciiWidth - rowOverhead) / HEX_BYTES_PER_ROW
        assertTrue("byte cell needs ${byteWidth}dp of ${byteRoom}dp", byteWidth <= byteRoom)
        assertTrue(
            "the old sixteen-byte cell was ${sixteenWidth}dp, the column is ${phoneWidth - offsetWidth - asciiWidth - rowOverhead}dp",
            sixteenWidth > phoneWidth - offsetWidth - asciiWidth - rowOverhead
        )
    }

    /**
     * The byte cells fill the column between the rules instead of bunching against
     * the left one: eight equal cells, spread edge to edge, so the bytes reach the
     * right rule the way MT Manager's do. Each ruler digit takes a cell of its own,
     * so it is centered over its byte even though a digit is half a byte's width.
     */
    @Test
    fun hex_byte_cells_fill_their_column_under_the_ruler() {
        val column = 240f
        var pxPerDp by mutableFloatStateOf(2f)
        compose.setContent {
            val density = LocalDensity.current
            pxPerDp = density.density
            CompositionLocalProvider(LocalDensity provides Density(density.density, CODE_FONT_SCALE_CAP)) {
                ELFTraceTheme {
                    Column(Modifier.width(column.dp)) {
                        HexByteCells(HEX_RULER, DarkThemeColors.textSecondary, fontWeight = FontWeight.Bold)
                        HexByteCells("41 41 41 41 41 41 41 41", DarkThemeColors.hexBytes)
                    }
                }
            }
        }
        compose.waitForIdle()

        val cellWidth = column * pxPerDp / HEX_BYTES_PER_ROW
        val cells = compose.onAllNodesWithText("41").fetchSemanticsNodes()
        val digits = (0 until HEX_BYTES_PER_ROW).map {
            compose.onNodeWithText(it.toString()).fetchSemanticsNode().boundsInRoot
        }
        assertEquals("one cell per byte", HEX_BYTES_PER_ROW, cells.size)
        cells.forEachIndexed { i, cell ->
            assertEquals(
                "byte $i fills its eighth of the column",
                (i + 0.5f) * cellWidth.toDouble(),
                cell.boundsInRoot.center.x.toDouble(),
                1.0
            )
            assertEquals(
                "ruler digit $i is centered over byte $i",
                cell.boundsInRoot.center.x.toDouble(),
                digits[i].center.x.toDouble(),
                1.0
            )
            assertTrue("byte $i fits its cell", cell.boundsInRoot.width.toDouble() < cellWidth.toDouble())
        }
    }

    /**
     * The 4-byte rule must read as one line down the table, the way the two column
     * rules do: the row draws it over its whole height and stacked rows touch, so
     * nothing paints a gap between one row's stroke and the next. It is drawn, not
     * laid out, so the eight bytes keep their even spacing.
     */
    @Test
    fun hex_mid_rule_runs_from_row_to_row() {
        val column = 360f
        var pxPerDp by mutableFloatStateOf(2f)
        compose.setContent {
            val density = LocalDensity.current
            pxPerDp = density.density
            CompositionLocalProvider(LocalDensity provides Density(density.density, CODE_FONT_SCALE_CAP)) {
                ELFTraceTheme {
                    Column(Modifier.width(column.dp)) {
                        repeat(2) {
                            HexRowLayout(
                                metrics = rememberHexTableMetrics(HEX_TABLE_FONT_SIZE),
                                midRule = true,
                                addressContent = {
                                    Text("00209470", color = DarkThemeColors.address, fontFamily = FontFamily.Monospace)
                                },
                                hexContent = {
                                    HexByteCells("41 41 41 41 41 41 41 41", DarkThemeColors.hexBytes)
                                },
                                asciiContent = {
                                    Text("AAAAAAAA", color = DarkThemeColors.operands, fontFamily = FontFamily.Monospace)
                                }
                            )
                        }
                    }
                }
            }
        }
        compose.waitForIdle()

        val panes = compose.onAllNodesWithTag(HEX_MID_RULE_CELL_TAG).fetchSemanticsNodes()
        assertEquals("one ruled byte pane per row", 2, panes.size)
        assertEquals(
            "the rows' mid rules meet with no gap",
            panes[0].boundsInRoot.bottom.toDouble(),
            panes[1].boundsInRoot.top.toDouble(),
            0.5
        )
        val glyph = compose.onAllNodesWithText("41").fetchSemanticsNodes().first()
        assertTrue(
            "the rule spans past the glyph band (pane ${panes[0].boundsInRoot.height}px, " +
                "glyph ${glyph.boundsInRoot.height}px)",
            panes[0].boundsInRoot.height > glyph.boundsInRoot.height + 5f * pxPerDp
        )
        val bytes = compose.onAllNodesWithText("41").fetchSemanticsNodes()
        val pitch = bytes[1].boundsInRoot.center.x - bytes[0].boundsInRoot.center.x
        val atRule = bytes[HEX_BYTES_PER_ROW / 2].boundsInRoot.center.x -
            bytes[HEX_BYTES_PER_ROW / 2 - 1].boundsInRoot.center.x
        // A real divider would take layout width and widen this gap by its dp width;
        // the 1 px slack is the cell boundaries rounding to whole pixels.
        assertEquals("the rule takes no width between bytes 3 and 4", pitch.toDouble(), atRule.toDouble(), 1.5)
    }

    /**
     * The ruler and the row agree: both are built from the same three columns, so a
     * ruler digit is centered over its byte, `01234567` sits over the gutter, and
     * neither the bytes nor the gutter overlaps its neighbor.
     */
    @Test
    fun hex_table_ruler_sits_over_the_row_columns() {
        var pxPerDp by mutableFloatStateOf(2f)
        compose.setContent {
            val density = LocalDensity.current
            pxPerDp = density.density
            CompositionLocalProvider(LocalDensity provides Density(density.density, CODE_FONT_SCALE_CAP)) {
                ELFTraceTheme {
                    Surface(color = DarkThemeColors.bg, modifier = Modifier.fillMaxWidth()) {
                        Box(Modifier.fillMaxWidth().padding(horizontal = 6.dp)) {
                            Column {
                                HexColumnHeader()
                                HermesHexRowView(
                                    hexRows(HermesHexPage(offset = 0, hex = "41".repeat(32))).first()
                                )
                            }
                        }
                    }
                }
            }
        }
        compose.waitForIdle()

        // 6 dp page padding plus the 4 dp cell padding.
        val pad = 10f * pxPerDp
        val offset = compose.onNodeWithText("00000000").fetchSemanticsNode().boundsInRoot
        val cells = compose.onAllNodesWithText("41").fetchSemanticsNodes()
        val ascii = compose.onNodeWithText("AAAAAAAA").fetchSemanticsNode().boundsInRoot
        val asciiRuler = compose.onNodeWithText("01234567").fetchSemanticsNode().boundsInRoot
        val digits = (0 until HEX_BYTES_PER_ROW).map {
            compose.onNodeWithText(it.toString()).fetchSemanticsNode().boundsInRoot
        }

        assertEquals("the offset sits at the cell's left edge", pad.toDouble(), offset.left.toDouble(), 1.0)
        assertEquals("one cell per byte", HEX_BYTES_PER_ROW, cells.size)
        assertEquals("ASCII ruler starts over the first character", ascii.left.toDouble(), asciiRuler.left.toDouble(), 1.0)
        cells.forEachIndexed { i, cell ->
            assertEquals(
                "ruler digit $i is centered over byte $i",
                cell.boundsInRoot.center.x.toDouble(),
                digits[i].center.x.toDouble(),
                1.0
            )
        }
        assertTrue("bytes start after the offset", cells.first().boundsInRoot.left > offset.right)
        assertTrue("the gutter starts after the bytes", ascii.left > cells.last().boundsInRoot.right)
        // Two 1 dp rules with a 2 dp gap, plus the 4 dp padding on each side of them.
        val cellWidth = cells[1].boundsInRoot.center.x - cells[0].boundsInRoot.center.x
        val byteRight = cells.last().boundsInRoot.center.x + cellWidth / 2
        assertEquals(
            "the double pane rule separates the panes",
            (12f * pxPerDp).toDouble(),
            (ascii.left - byteRight).toDouble(),
            1.5
        )
    }

    /**
     * The rules are chrome the eye has to read: `textSecondary` at
     * [HEX_COLUMN_RULE_ALPHA] is about 1.6:1 on the day row and 1.9:1 at night,
     * where the old `border` at 0.6 was ~1.1:1 and 1.3:1. The 4-byte mid rule is
     * visible too, but stays quieter than the rules it divides.
     */
    @Test
    fun hex_table_rules_stay_visible_in_both_palettes() {
        listOf(DarkThemeColors, LightThemeColors).forEach { palette ->
            val mode = if (palette.isDark) "night" else "day"
            val rule = palette.textSecondary
                .copy(alpha = HEX_COLUMN_RULE_ALPHA)
                .compositeOver(palette.surface)
            val mid = palette.textSecondary
                .copy(alpha = HEX_MID_RULE_ALPHA)
                .compositeOver(palette.surface)
            val ruleContrast = contrastRatio(rule, palette.surface)
            val midContrast = contrastRatio(mid, palette.surface)
            assertTrue(
                "$mode column rule reads (${"%.2f".format(ruleContrast)}:1)",
                ruleContrast >= 1.5
            )
            assertTrue(
                "$mode 4-byte rule reads (${"%.2f".format(midContrast)}:1)",
                midContrast >= 1.3
            )
            assertTrue(
                "$mode 4-byte rule stays quieter than the column rule",
                midContrast < ruleContrast
            )
        }
    }

    /**
     * The ruler is pinned above the list instead of being its first item: on the old
     * layout the header took item 0, so the first fling carried it off the top and
     * left the rows unlabeled. A jump to row *n* must also land on row *n*, which
     * is why the header is no longer counted in the item index.
     */
    @Test
    fun hex_ruler_stays_pinned_above_the_scrolling_rows() {
        val rowCount = 400
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg, modifier = Modifier.fillMaxWidth()) {
                    val metrics = rememberHexTableMetrics(HEX_TABLE_FONT_SIZE)
                    HexTable(metrics = metrics) {
                        itemsIndexed((0 until rowCount).toList()) { index, _ ->
                            HexRowLayout(
                                metrics = metrics,
                                midRule = true,
                                addressContent = {
                                    Text(
                                        text = "%08X".format(index * HEX_BYTES_PER_ROW),
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = HEX_TABLE_FONT_SIZE,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                },
                                hexContent = {
                                    HexByteCells("41 41 41 41 41 41 41 41", DarkThemeColors.hexBytes)
                                },
                                asciiContent = {
                                    Text(
                                        text = "AAAAAAAA",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = HEX_TABLE_FONT_SIZE,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            )
                        }
                    }
                }
            }
        }
        compose.waitForIdle()

        val rulerTop = compose.onNodeWithText(HEX_ASCII_RULER).fetchSemanticsNode().boundsInRoot.top
        val firstRowTop = compose.onNodeWithText("00000000").fetchSemanticsNode().boundsInRoot.top
        assertTrue("row 0 starts below the ruler", firstRowTop >= rulerTop)

        compose.onNode(hasScrollAction()).performScrollToIndex(rowCount - 1)
        compose.waitForIdle()

        compose.onNodeWithText(HEX_ASCII_RULER).assertIsDisplayed()
        assertEquals(
            "the ruler does not move with the rows",
            rulerTop.toDouble(),
            compose.onNodeWithText(HEX_ASCII_RULER).fetchSemanticsNode().boundsInRoot.top.toDouble(),
            0.5
        )
        compose.onAllNodesWithText("00000000").assertCountEquals(0)
        compose.onNodeWithText("%08X".format((rowCount - 1) * HEX_BYTES_PER_ROW)).assertIsDisplayed()
    }

    private fun contrastRatio(a: Color, b: Color): Double {
        val la = relativeLuminance(a)
        val lb = relativeLuminance(b)
        return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
    }

    private fun relativeLuminance(color: Color): Double {
        fun channel(v: Float): Double {
            val s = v.toDouble()
            return if (s <= 0.03928) s / 12.92 else Math.pow((s + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(color.red) + 0.7152 * channel(color.green) + 0.0722 * channel(color.blue)
    }
}
