package io.elftrace.app.ui

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.snapshots.SnapshotStateMap
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.AbstractComposeView
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import io.elftrace.app.core.JNIBridge
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunction
import io.elftrace.app.core.models.HermesFunctionCalls
import io.elftrace.app.core.models.HermesFunctionRef
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.core.models.HermesStringXref
import io.elftrace.app.core.models.PackageHermes
import io.elftrace.app.core.models.PackageHermesFunction
import io.elftrace.app.core.models.PackageHermesPage
import io.elftrace.app.core.models.PackageHermesSummary
import io.elftrace.app.ui.screens.CODE_CHUNK_LINES
import io.elftrace.app.ui.screens.HASM_MAX_BYTES
import io.elftrace.app.ui.screens.HASM_MAX_LINES
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.screens.HermesCompactValueField
import io.elftrace.app.ui.screens.HermesInstructionEditor
import io.elftrace.app.ui.screens.HermesPatchEditor
import io.elftrace.app.ui.screens.HermesRow
import io.elftrace.app.ui.screens.HermesCallRow
import io.elftrace.app.ui.screens.HermesFunctionCallsDialog
import io.elftrace.app.ui.screens.HermesStringsEmptyState
import io.elftrace.app.ui.screens.HermesXrefRow
import io.elftrace.app.ui.screens.HEX_COLUMN_WIDTH
import io.elftrace.app.ui.screens.chunkCode
import io.elftrace.app.ui.screens.highlightPseudoC
import io.elftrace.app.ui.screens.findMatches
import io.elftrace.app.ui.screens.hexLines
import io.elftrace.app.ui.screens.hasmBytes
import io.elftrace.app.ui.screens.hasmEditorPane
import io.elftrace.app.ui.screens.hasmEditorView
import io.elftrace.app.ui.screens.hasmLines
import io.elftrace.app.ui.screens.hasmTooLarge
import io.elftrace.app.ui.screens.lineOf
import io.elftrace.app.ui.screens.spliceHasmLine
import io.elftrace.app.ui.screens.dialogWindow
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.screens.chunkStartOffsets
import io.elftrace.app.ui.screens.revealSearchHit
import io.elftrace.app.ui.screens.searchHitTint
import io.elftrace.app.ui.screens.SearchHitActiveBg
import io.elftrace.app.ui.screens.SearchHitActiveText
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LightThemeColors
import java.io.File
import kotlin.math.abs
import kotlin.math.pow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog
import androidx.compose.foundation.text.input.TextFieldState

/**
 * Renders the Hermes decompile row on the JVM and taps it open, so the JS
 * actually being shown is checked, not only that the composable compiles.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w390dp-h844dp-xhdpi")
class HermesDecompileSnapshotTest {

    @get:Rule
    val compose = createComposeRule()

    private val bundle = PackageHermes(
        name = "assets/index.android.bundle",
        size = 3_418_112,
        summary = PackageHermesSummary(
            version = 96,
            functions = 15_204,
            strings = 41_887,
            roundtrip_identical = true
        )
    )

    private val functions = listOf(
        PackageHermesFunction(
            index = 3,
            name = "add",
            source = "function add(a, b) {\n  return a + b;\n}"
        ),
        PackageHermesFunction(index = 9, name = "greet"),
        PackageHermesFunction(index = 12, name = "loadConfig", error = "function has no trustworthy body")
    )

    private val page = PackageHermesPage(
        functions = functions,
        matched = 2030,
        offset = 0,
        nextOffset = 3,
        trustworthy = 2030,
        totalFunctions = 18_894
    )

    @Test
    fun row_opens_onto_decompiled_source() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesRow(
                            bundle = bundle,
                            selected = true,
                            page = page,
                            loading = false,
                            error = null,
                            onLookup = {}
                        )
                    }
                }
            }
        }
        compose.onNodeWithText("Decompile").performClick()
        compose.onNodeWithText("add", substring = true).assertIsDisplayed()
        compose.onNodeWithText("function has no trustworthy body").assertIsDisplayed()
        // The coverage line has to say how much of the bundle is reachable, so a
        // short list is never read as the whole file.
        compose.onNodeWithText("headers resolved", substring = true).assertIsDisplayed()
        // Every collapsed function carries a "Show" label; opening the first
        // one has to put its JavaScript on screen.
        compose.onAllNodesWithText("Show")[0].performClick()
        compose.onNodeWithText("return a + b", substring = true).assertIsDisplayed()
        snapshot("hermes-row-grown")
    }

    @Test
    fun row_shows_why_a_bundle_failed() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesRow(
                            bundle = bundle,
                            selected = true,
                            page = null,
                            loading = false,
                            error = "unsupported bytecode version 121",
                            onLookup = {}
                        )
                    }
                }
            }
        }
        compose.onNodeWithText("Decompile").performClick()
        compose.onNodeWithText("unsupported bytecode version 121").assertIsDisplayed()
        snapshot("hermes-row-error")
    }

    /**
     * JNI looks the bundle entry points up as
     * `Java_io_elftrace_app_core_JNIBridge_hbcOpen0`, so the declarations have to
     * keep their plain names. An `internal` modifier makes Kotlin mangle them to
     * `hbcOpen0$app`, and opening a bundle then dies with UnsatisfiedLinkError
     * on the device.
     */
    @Test
    fun hbc_native_methods_keep_unmangled_jni_names() {
        val nativeNames = JNIBridge::class.java.declaredMethods
            .filter { java.lang.reflect.Modifier.isNative(it.modifiers) }
            .map { it.name }
            .filter { it.startsWith("hbc") }
            .toSet()
        assertEquals(
            setOf(
                "hbcOpen0", "hbcOpenPath0", "hbcLastError0", "hbcSummary0", "hbcFunctions0",
                "hbcStrings0", "hbcStringXrefs0", "hbcFunctionCalls0", "hbcDisasm0",
                "hbcDecompile0",
                "hbcPatchFunction0", "hbcPatchString0", "hbcPreviewString0", "hbcDiffBuilds0", "hbcExportOpen0",
                "hbcHex0", "hbcBytes0", "hbcClose0",
            ),
            nativeNames,
        )
    }

    /**
     * A 50 KB Hermes function decompiles to hundreds of KB, and laying that out
     * as one Text froze the Code tab until Android raised an ANR. The tab now
     * draws blocks of [CODE_CHUNK_LINES] lines, so the split has to keep every
     * line in order and a search hit has to resolve to the block holding it.
     */
    @Test
    fun decompiled_code_is_split_into_lazily_measured_blocks() {
        val lineCount = 501
        val lines = (0 until lineCount - 1).map { "loc_$it:" } + "  call needle()"
        val text = lines.joinToString("\n")

        val chunks = chunkCode(text)
        assertEquals((lineCount + CODE_CHUNK_LINES - 1) / CODE_CHUNK_LINES, chunks.size)
        assertEquals(text, chunks.joinToString("\n"))
        assertEquals(lineCount, chunks.sumOf { it.lines().size })

        val offset = text.indexOf("needle")
        val line = lineOf(text, offset)
        assertEquals(lineCount - 1, line)
        assertEquals(chunks.lastIndex, line / CODE_CHUNK_LINES)
        assertEquals(listOf(offset), findMatches(text, "NEEDLE"))
    }

    /**
     * The active hit has to stand out from the rest (MT Manager style): solid
     * amber with dark type under the current match, a faint amber wash under
     * every other one that leaves the token colour alone. Before this, every
     * hit was the same 26 % amber and the active one was lost.
     */
    @Test
    fun active_search_hit_is_solid_and_the_rest_stay_faint() {
        val code = "int a = needle;\nint b = needle;"
        val colors = DarkThemeColors
        val activeAt = code.indexOf("needle")

        val withActive = highlightPseudoC(code, "needle", colors, activeStart = activeAt)
        val active = withActive.spanStyles.single { it.start == activeAt && it.end == activeAt + 6 }
        assertEquals(SearchHitActiveBg, active.item.background)
        assertEquals(SearchHitActiveText, active.item.color)
        assertEquals(FontWeight.Bold, active.item.fontWeight)
        val inactive = withActive.spanStyles.single { it.start == code.lastIndexOf("needle") }
        assertEquals(searchHitTint(colors), inactive.item.background)
        assertEquals(Color.Unspecified, inactive.item.color)
        assertNull(inactive.item.fontWeight)

        val noneActive = highlightPseudoC(code, "needle", colors)
        assertEquals(2, noneActive.spanStyles.count { it.item.background == searchHitTint(colors) })
        assertEquals(0, noneActive.spanStyles.count { it.item.background == SearchHitActiveBg })
    }

    /** Active pair clears WCAG AA for body text; the inactive wash stays faint. */
    @Test
    fun active_search_hit_pair_clears_aa_contrast() {
        fun relative(c: Color): Double {
            fun lin(v: Float) = if (v <= 0.03928f) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
            return 0.2126 * lin(c.red) + 0.7152 * lin(c.green) + 0.0722 * lin(c.blue)
        }
        val a = relative(SearchHitActiveBg)
        val b = relative(SearchHitActiveText)
        val ratio = (maxOf(a, b) + 0.05) / (minOf(a, b) + 0.05)
        assertTrue("active hit pair is $ratio:1", ratio >= 4.5)
        assertTrue("dark wash is 22 %", abs(searchHitTint(DarkThemeColors).alpha - 0.22f) < 0.01f)
        assertTrue("day wash stays light", searchHitTint(LightThemeColors).alpha <= 0.15f)
    }

    /**
     * The string table's filter sits above a fixed-height list, so it has to be
     * one 40 dp line. The OutlinedTextField it replaced carried a floating
     * label and was ~64 dp tall, which pushed string rows off screen behind the
     * keyboard.
     */
    @Test
    fun string_filter_is_one_compact_line() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        FilterField(remember { TextFieldState("str_") }, "Filter strings")
                    }
                }
            }
        }
        val field = compose.onNodeWithContentDescription("Filter strings").assertIsDisplayed()
        val expectedPx = with(compose.density) { 40.dp.toPx() }
        assertEquals(expectedPx.toDouble(), field.fetchSemanticsNode().size.height.toDouble(), 1.0)
        compose.onNodeWithContentDescription("Clear filter").assertIsDisplayed()
        snapshot("hermes-string-filter")
    }

    /**
     * The HASM editor was a bottom sheet, where the keyboard sat over Cancel and
     * Apply Patch. It is a full-screen dialog now: both actions stay in the top
     * bar and the editor takes the rest of the screen.
     */
    @Test
    fun hasm_editor_is_full_screen_with_its_actions_in_the_top_bar() {
        compose.setContent {
            ELFTraceTheme {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("global").assertIsDisplayed()
        compose.onNodeWithText("Cancel").assertIsDisplayed()
        compose.onNodeWithText("Apply Patch").assertIsDisplayed()
        compose.onNodeWithContentDescription("HASM source").assertIsDisplayed()

        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onNode(isDialog()).captureToImage().asAndroidBitmap()
        File(dir, "hermes-hasm-editor.png").outputStream().use {
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    /**
     * The patch value field now shares the filter's one-line shape. It used to
     * be an OutlinedTextField with a floating label (~64 dp), which pushed the
     * string rows off screen once the keyboard opened.
     */
    @Test
    fun string_value_field_is_one_compact_line() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesCompactValueField(
                            label = "New value · #12",
                            state = remember { TextFieldState("hello") },
                            isError = false
                        )
                    }
                }
            }
        }
        val field = compose.onNodeWithContentDescription("New value · #12").assertIsDisplayed()
        val expectedPx = with(compose.density) { 44.dp.toPx() }
        assertEquals(expectedPx.toDouble(), field.fetchSemanticsNode().size.height.toDouble(), 1.0)
        compose.onNodeWithText("New value · #12", useUnmergedTree = true).assertIsDisplayed()
        snapshot("hermes-string-value-field")
    }

    /**
     * A cross-reference is a flat row: name with the offset right-aligned on the
     * first line, the opcode on the second. The old row was a bordered card that
     * glued the opcode and offset together with a "·", so they read as one run-on
     * string and the borders competed with the list.
     */
    @Test
    fun xref_row_splits_opcode_and_offset_without_a_dot() {
        var jumped: HermesStringXref? = null
        val ref = HermesStringXref(
            functionId = 42,
            name = "renderList",
            offset = 0x23,
            functionOffset = 0x10,
            opcode = "PutByIdLoose"
        )
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesXrefRow(ref = ref, onClick = { jumped = ref })
                    }
                }
            }
        }
        compose.onNodeWithText("renderList").assertIsDisplayed()
        compose.onNodeWithText("PutByIdLoose").assertIsDisplayed()
        compose.onNodeWithText("0x00000023").assertIsDisplayed()
        compose.onAllNodesWithText("·", substring = true).assertCountEquals(0)
        compose.onNodeWithText("renderList").performClick()
        assertSame(ref, jumped)
    }

    /**
     * A Calls row follows the cross-reference shape: name and instruction offset
     * on the first line, the creating opcode and its function id on the second,
     * with no "·" to glue them into one run-on string.
     */
    @Test
    fun call_row_shows_the_opcode_and_jumps_to_that_function() {
        var jumped: HermesFunctionRef? = null
        val ref = HermesFunctionRef(
            functionId = 25350,
            name = "func_25350",
            offset = 0x35,
            functionOffset = 0x62C00,
            opcode = "CreateAsyncClosure"
        )
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesCallRow(ref = ref, onClick = { jumped = ref })
                    }
                }
            }
        }
        compose.onNodeWithText("func_25350").assertIsDisplayed()
        compose.onNodeWithText("0x00000035").assertIsDisplayed()
        compose.onNodeWithText("CreateAsyncClosure  fn #25350").assertIsDisplayed()
        compose.onAllNodesWithText("·", substring = true).assertCountEquals(0)
        compose.onNodeWithText("func_25350").performClick()
        assertSame(ref, jumped)
    }

    /** Both halves of the sheet in one rounded dialog, from a decoded record. */
    @Test
    fun calls_dialog_lists_callers_and_closures() {
        var jumped: HermesFunctionRef? = null
        val calls = HermesFunctionCalls(
            id = 25350,
            name = "func_25350",
            callers = listOf(
                HermesFunctionRef(functionId = 12, name = "global", offset = 35, functionOffset = 1024, opcode = "CreateClosure")
            ),
            closures = listOf(
                HermesFunctionRef(functionId = 25351, name = "func_25351", offset = 64, functionOffset = 393216, opcode = "CreateAsyncClosure")
            )
        )
        compose.setContent {
            ELFTraceTheme {
                HermesFunctionCallsDialog(
                    calls = calls,
                    onDismiss = {},
                    onJump = { jumped = it }
                )
            }
        }
        compose.onNodeWithText("Calls").assertIsDisplayed()
        compose.onNode(isDialog()).assertIsDisplayed()
        compose.onNodeWithText("fn #25350 · 1 caller · 1 closure").assertIsDisplayed()
        // One section at a time behind the same segmented switch the ELF Calls
        // dialog uses; the counts sit in the labels.
        compose.onNodeWithText("Callers (1)").assertIsDisplayed()
        compose.onNodeWithText("Closures (1)").assertIsDisplayed()
        compose.onNodeWithText("global").assertIsDisplayed()
        compose.onAllNodesWithText("func_25351").assertCountEquals(0)

        compose.onNodeWithText("Closures (1)").performClick()
        compose.onNodeWithText("func_25351").assertIsDisplayed()
        compose.onAllNodesWithText("global").assertCountEquals(0)
        compose.onNodeWithText("func_25351").performClick()
        assertEquals(25351, jumped?.functionId)

        // PNG for eyeballing, as BinaryLayoutRowsTest does:
        // app/build/reports/screenshots/hermes-calls-dialog.png
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        File(dir, "hermes-calls-dialog.png").outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap()
                .compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    /** A function with no closure edges says so instead of showing an empty sheet. */
    @Test
    fun calls_dialog_reports_a_function_with_no_edges() {
        compose.setContent {
            ELFTraceTheme {
                HermesFunctionCallsDialog(
                    calls = HermesFunctionCalls(id = 9000, name = "func_9000"),
                    onDismiss = {},
                    onJump = {}
                )
            }
        }
        compose.onNodeWithText("fn #9000 · 0 callers · 0 closures").assertIsDisplayed()
        compose.onNodeWithText("No function creates a closure here, and this body creates none.")
            .assertIsDisplayed()
        compose.onAllNodesWithText("Callers").assertCountEquals(0)
    }

    /**
     * Eight bytes a row: a sixteen-byte row pushed the last hex bytes and the
     * ASCII gutter off a phone column. The padding comes from the same constants
     * the renderer uses.
     */
    @Test
    fun hermes_hex_rows_hold_eight_bytes_and_their_ascii() {
        val bytes = (0..15).toList() + listOf(0x41, 0x42, 0x43, 0x44)
        val page = HermesHexPage(
            offset = 0x1000,
            length = bytes.size,
            total = 0x1000,
            hex = bytes.joinToString("") { "%02x".format(it) }
        )

        val lines = hexLines(page)

        assertEquals(3, lines.size)
        // Uppercase, one space between bytes, ASCII unpiped and blanks for non-printables.
        assertEquals("%08X  %-${HEX_COLUMN_WIDTH}s  ${" ".repeat(8)}".format(0x1000, "00 01 02 03 04 05 06 07"), lines[0])
        assertEquals("%08X  %-${HEX_COLUMN_WIDTH}s  ${" ".repeat(8)}".format(0x1008, "08 09 0A 0B 0C 0D 0E 0F"), lines[1])
        assertEquals("%08X  %-${HEX_COLUMN_WIDTH}s  ABCD    ".format(0x1010, "41 42 43 44"), lines[2])
        assertTrue(lines.all { it.substring(10, 10 + HEX_COLUMN_WIDTH).isNotBlank() })
    }

    /**
     * Reading the string table of a large bundle takes seconds: the pane has to
     * say it is loading, not claim the bundle has no strings and "0 strings".
     */
    @Test
    fun strings_pane_says_loading_before_claiming_the_bundle_is_empty() {
        val loading = mutableStateOf(true)
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Box(Modifier.fillMaxSize()) {
                        HermesStringsEmptyState(loading = loading.value, query = "")
                    }
                }
            }
        }
        compose.onNodeWithText("Loading strings").assertIsDisplayed()
        compose.onAllNodesWithText("This bundle has no strings").assertCountEquals(0)

        loading.value = false
        compose.onNodeWithText("This bundle has no strings").assertIsDisplayed()
        compose.onAllNodesWithText("Loading strings").assertCountEquals(0)
    }

    /**
     * The header keeps a single primary action: Cancel is muted, and the old
     * always-on helper sentence is gone so the editor starts right under the bar.
     */
    @Test
    fun hasm_editor_top_bar_keeps_only_apply_patch_as_primary() {
        compose.setContent {
            ELFTraceTheme {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Cancel").assertIsDisplayed()
        compose.onNodeWithText("Apply Patch").assertIsDisplayed()
        compose.onNodeWithText("HASM is assembled and re-parsed before it is kept.")
            .assertDoesNotExist()
    }

    /**
     * A failed assemble is the only thing that puts a banner under the top bar.
     */
    @Test
    fun hasm_editor_shows_an_error_banner_only_after_a_failed_apply() {
        compose.setContent {
            ELFTraceTheme {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, onError -> onError("unexpected token at line 2") },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("unexpected token at line 2").assertDoesNotExist()
        compose.onNodeWithText("Apply Patch").performClick()
        compose.onNodeWithText("unexpected token at line 2").assertIsDisplayed()
    }

    /**
     * `global` is a 50 KB function, ~10k HASM lines. Mounting it as one document
     * ANRed the tab, so above the limit the editor is not created at all: the
     * dialog says why and points at the per-instruction editor, and Apply patch
     * stays disabled because there is nothing to apply.
     */
    @Test
    fun hasm_editor_refuses_a_50k_function_instead_of_mounting_it() {
        val hasm = (0 until 12_000).joinToString("\n") { "LoadConstUInt8 r${it % 8}, $it" }
        assertTrue("fixture is over the line limit", hasmLines(hasm) > HASM_MAX_LINES)
        assertTrue("fixture is over the byte limit", hasmBytes(hasm) > HASM_MAX_BYTES)
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(id = 4, name = "global", hasm = hasm),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("HASM TOO LARGE").assertIsDisplayed()
        compose.onNodeWithText("Apply Patch").assertIsNotEnabled()
        assertNull("no editor is mounted for a document this size", findView(dialogDecorView(), EditText::class.java))
    }

    /**
     * The editor wraps instead of scrolling sideways: one instruction stays
     * readable at a phone width, and every row keeps its offset in view.
     */
    @Test
    fun hasm_editor_soft_wraps_a_long_line() {
        val field = hasmEditorView(
            context = RuntimeEnvironment.getApplication(),
            textColor = android.graphics.Color.BLACK,
            accentColor = android.graphics.Color.MAGENTA,
            paddingPx = 0,
            initial = "LoadConstUInt8 " + "x".repeat(400),
            onTextChanged = {}
        )
        field.measure(
            View.MeasureSpec.makeMeasureSpec(300, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(2000, View.MeasureSpec.AT_MOST)
        )
        field.layout(0, 0, field.measuredWidth, field.measuredHeight)

        assertTrue("a long line wraps onto more than one row", field.lineCount > 1)
        assertTrue(
            "the first row ends before the end of the text",
            field.layout.getLineEnd(0) < field.text.length
        )
    }

    /**
     * The caret, its handles and the selection band carry the app accent, so the
     * HASM editor matches the String Table instead of the platform cursor.
     */
    @Test
    fun hasm_editor_caret_and_selection_use_the_accent_colour() {
        val accent = android.graphics.Color.MAGENTA
        val field = hasmEditorView(
            context = RuntimeEnvironment.getApplication(),
            textColor = android.graphics.Color.BLACK,
            accentColor = accent,
            paddingPx = 0,
            initial = "LoadConstUInt8 r0, 1",
            onTextChanged = {}
        )
        assertEquals(
            "the selection band is the accent at 25%",
            android.graphics.Color.argb(64, 255, 0, 255),
            field.highlightColor
        )
        assertTrue(
            "the caret is drawn in the accent",
            accent in (field.textCursorDrawable?.paintedColours() ?: emptySet())
        )
        listOf(field.textSelectHandle, field.textSelectHandleLeft, field.textSelectHandleRight)
            .filterNotNull()
            .forEach { handle ->
                assertTrue(
                    "every selection handle is drawn in the accent",
                    accent in handle.paintedColours()
                )
            }
    }

    /** Solid colours a drawable actually paints when given a small box to fill. */
    private fun Drawable.paintedColours(): Set<Int> {
        val width = 24
        val height = 32
        setBounds(0, 0, width, height)
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        draw(Canvas(bitmap))
        return buildSet {
            for (y in 0 until height) {
                for (x in 0 until width) add(bitmap.getPixel(x, y))
            }
        }
    }

    /** The pane owns the scroll, so a vertical drag can fling like the lists. */
    @Test
    fun hasm_editor_scrolls_through_a_platform_scroll_view() {
        val pane = hasmEditorPane(
            context = RuntimeEnvironment.getApplication(),
            textColor = android.graphics.Color.BLACK,
            accentColor = android.graphics.Color.MAGENTA,
            paddingPx = 0,
            initial = (0 until 400).joinToString("\n") {
                "%08x LoadConstUInt8 r${it % 8}, $it".format(it * 5)
            },
            onTextChanged = {}
        )
        assertTrue("the editor is a filling ScrollView", pane.isFillViewport)
        assertTrue("nested scroll stays enabled", pane.isNestedScrollingEnabled)
        assertFalse("the pane draws no scroll bar, like Decompile and Disasm", pane.isVerticalScrollBarEnabled)
        val field = pane.getChildAt(0) as EditText
        assertFalse("the field must not draw a scroll bar of its own", field.isVerticalScrollBarEnabled)

        pane.measure(
            View.MeasureSpec.makeMeasureSpec(300, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(600, View.MeasureSpec.EXACTLY)
        )
        pane.layout(0, 0, pane.measuredWidth, pane.measuredHeight)

        assertTrue(
            "400 lines are taller than the ${pane.height}px viewport",
            field.height > pane.height
        )
        assertFalse("the field has no scroll range to steal the drag", field.canScrollVertically(1))
    }

    /** A document under the limit still opens, unchanged and editable. */
    @Test
    fun hasm_editor_opens_a_small_function() {
        val hasm = (0 until 40).joinToString("\n") {
            "%08x LoadConstUInt8 r${it % 8}, $it".format(it * 5)
        }
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "renderList", size = 600),
                    disassembly = HermesDisassembly(id = 4, name = "renderList", hasm = hasm),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Apply Patch").assertIsDisplayed().assertIsEnabled()

        val editor = requireNotNull(findView(dialogDecorView(), EditText::class.java)) { "HASM editor" }
        assertEquals(hasm.length, editor.text.length)
        assertEquals(Typeface.MONOSPACE, editor.typeface)
        assertFalse(editor.isSingleLine)
        assertTrue(editor.inputType and InputType.TYPE_TEXT_FLAG_MULTI_LINE != 0)
        assertTrue(editor.inputType and InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS != 0)
    }

    /**
     * Tapping a Disasm row edits that one instruction: the change is spliced
     * into the function's HASM by offset and handed to the native assembler, so
     * a 10k-line function never has to be laid out to patch one line.
     */
    @Test
    fun instruction_editor_splices_one_line_by_offset() {
        val hasm = listOf(
            "00000000 LoadConstUInt8 r0, 1",
            "00000005 LoadConstUInt8 r1, 2",
            "0000000a Ret r0"
        ).joinToString("\n")
        var applied: String? = null
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesInstructionEditor(
                    function = HermesFunction(id = 4, name = "renderList", size = 60),
                    disassembly = HermesDisassembly(id = 4, name = "renderList", hasm = hasm),
                    row = io.elftrace.app.core.models.HermesRow(
                        offset = 5,
                        size = 5,
                        mnemonic = "LoadConstUInt8",
                        operands = "r1, 2"
                    ),
                    busy = false,
                    onApply = { patched, _ -> applied = patched },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("0x00000005 · renderList").assertIsDisplayed()

        compose.onNodeWithContentDescription("Instruction line").performTextReplacement("00000005 LoadConstUInt8 r1, 9")
        compose.onNodeWithText("Apply Patch").performClick()

        assertEquals(
            "00000000 LoadConstUInt8 r0, 1\n" +
                "00000005 LoadConstUInt8 r1, 9\n" +
                "0000000a Ret r0",
            applied
        )
    }

    /** Splice keeps every other line, and refuses an offset that is not there. */
    @Test
    fun splice_replaces_only_the_line_at_the_offset() {
        val hasm = "; header comment\n" +
            "00000000 LoadConstUInt8 r0, 1\n" +
            "\n" +
            "00000005 Ret r0"
        assertEquals(
            "; header comment\n00000000 LoadConstUInt8 r0, 7\n\n00000005 Ret r0",
            spliceHasmLine(hasm, 0L, "00000000 LoadConstUInt8 r0, 7")
        )
        assertNull(spliceHasmLine(hasm, 0x20L, "00000020 Ret r0"))
        assertNull(spliceHasmLine(hasm, 0L, "   "))
    }

    /** The guard is on both numbers, and inside them the document still opens. */
    @Test
    fun hasm_guard_counts_bytes_and_lines() {
        assertFalse(hasmTooLarge("00000000 Ret r0\n"))
        assertTrue(hasmTooLarge("x".repeat(HASM_MAX_BYTES + 1)))
        assertTrue(hasmTooLarge((0..HASM_MAX_LINES).joinToString("\n") { "00000000 Ret r0" }))
        assertEquals(HASM_MAX_LINES, hasmLines((0 until HASM_MAX_LINES).joinToString("\n") { "l" }))
        assertEquals(3, hasmLines("a\nb\nc\n"))
    }

    /**
     * The dialog has its own window, so the bar-icon appearance is applied to
     * that window, and the view it is read from has to live inside the dialog.
     * Read above the Dialog call, LocalView is the activity's own view and no
     * dialog window is above it, so day mode kept white icons on a light bar.
     */
    @Test
    fun hasm_editor_resolves_the_window_of_its_own_dialog() {
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Apply Patch").assertIsDisplayed()

        val window = requireNotNull(requireNotNull(ShadowDialog.getLatestDialog()).window)
        val content = requireNotNull(findView(window.decorView, AbstractComposeView::class.java))
        assertSame(window, content.dialogWindow())

        val activitySide = FrameLayout(RuntimeEnvironment.getApplication())
        activitySide.addView(View(activitySide.context))
        assertNull(activitySide.dialogWindow())
        assertNull(activitySide.getChildAt(0).dialogWindow())
    }

    /** Day mode means dark bar icons, which the dialog window has to be told. */
    @Test
    fun hasm_editor_lightens_the_status_bar_icons_in_day_mode() {
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Apply Patch").assertIsDisplayed()

        val window = requireNotNull(requireNotNull(ShadowDialog.getLatestDialog()).window)
        assertTrue(WindowCompat.getInsetsController(window, window.decorView).isAppearanceLightStatusBars)
    }

    private fun dialogDecorView(): View =
        requireNotNull(requireNotNull(ShadowDialog.getLatestDialog()).window).decorView

    private fun <T : View> findView(root: View, type: Class<T>): T? {
        if (type.isInstance(root)) return type.cast(root)
        if (root is ViewGroup) {
            for (index in 0 until root.childCount) {
                findView(root.getChildAt(index), type)?.let { return it }
            }
        }
        return null
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}

/**
 * The search jump used to stop at the top of the 120-line block, so a hit on the
 * block's 110th line sat ~2000 px below the fold and the arrow looked dead. This
 * drives the real scroll on a real LazyColumn and checks the hit's own line ends
 * up on screen.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w390dp-h844dp-xhdpi")
class DecompileSearchScrollTest {

    @get:Rule
    val compose = createComposeRule()

    private val text = (0 until 600).joinToString("\n") {
        if (it == 350) "  call needle()" else "  loc_${it}:"
    }
    private val chunks = chunkCode(text)
    private val starts = chunkStartOffsets(chunks)
    private val offset = text.indexOf("needle")
    private val block = lineOf(text, offset) / CODE_CHUNK_LINES

    @Test
    fun the_hit_line_is_centred_not_the_block_top() {
        lateinit var state: LazyListState
        lateinit var layouts: SnapshotStateMap<Int, TextLayoutResult>
        lateinit var scope: CoroutineScope

        compose.setContent {
            state = rememberLazyListState()
            layouts = remember { mutableStateMapOf<Int, TextLayoutResult>() }
            scope = rememberCoroutineScope()
            LazyColumn(state = state, modifier = Modifier.fillMaxSize()) {
                itemsIndexed(chunks) { index, chunk ->
                    Text(
                        text = chunk,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        lineHeight = 18.sp,
                        onTextLayout = { layouts[index] = it }
                    )
                }
            }
        }
        compose.waitForIdle()

        // Park the block at the viewport top, the way the old jump did.
        compose.runOnUiThread { scope.launch { state.scrollToItem(block) } }
        compose.waitUntil(5_000) { layouts.containsKey(block) }
        val layout = layouts.getValue(block)
        val lineTop = layout.getLineTop(layout.getLineForOffset(offset - starts[block]))
        val viewport = state.layoutInfo.viewportSize.height
        assertTrue(
            "block-top scroll must leave the hit off-screen to prove the bug ($lineTop vs $viewport)",
            lineTop > viewport
        )

        compose.runOnUiThread { scope.launch { revealSearchHit(state, layouts, starts, text, offset) } }
        compose.waitUntil(5_000L) {
            val item = state.layoutInfo.visibleItemsInfo.firstOrNull { it.index == block }
            val viewportNow = state.layoutInfo.viewportSize.height
            val top = item?.offset?.plus(lineTop)
            top != null && top >= 0 && top < viewportNow
        }
    }
}
