package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import io.elftrace.app.core.models.BuildDiffReport
import io.elftrace.app.core.models.BuildDiffSide
import io.elftrace.app.core.models.DiffDetailRef
import io.elftrace.app.core.models.DiffDetailRow
import io.elftrace.app.core.models.DiffFunction
import io.elftrace.app.core.models.DiffFunctionRef
import io.elftrace.app.core.models.DiffStringTable
import io.elftrace.app.ui.screens.BuildDiffSheet
import io.elftrace.app.ui.screens.diffRowSubLine
import io.elftrace.app.ui.screens.percent
import io.elftrace.app.ui.screens.summaryLine
import io.elftrace.app.ui.theme.ELFTraceTheme
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/** Renders the build-diff sheet and pins the summary and side-by-side rows. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class BuildDiffSheetTest {

    @get:Rule
    val compose = createComposeRule()

    private val oldSide = BuildDiffSide(
        path = "cache/libdemo-v1.so",
        arch = "aarch64",
        functionCount = 4,
        named = 4
    )
    private val newSide = oldSide.copy(path = "cache/libdemo-v2.so", functionCount = 4)
    private val changed = DiffFunction(
        status = "changed",
        name = "changed",
        matchReason = "name",
        similarity = 0.15,
        blockSimilarity = 0.0,
        old = DiffFunctionRef(address = "0x1", name = "changed", size = 8),
        new = DiffFunctionRef(address = "0x2", name = "changed", size = 24),
        callsRemoved = listOf("helper"),
        blocksAdded = 1,
        blocksRemoved = 1,
        detail = listOf(
            DiffDetailRow(
                kind = "old",
                old = DiffDetailRef("0x1", "add w0, w0, #1")
            ),
            DiffDetailRow(
                kind = "new",
                new = DiffDetailRef("0x2", "sub sp, sp, #16")
            )
        )
    )
    private val added = DiffFunction(
        status = "added",
        name = "added",
        blocksAdded = 1,
        new = DiffFunctionRef(address = "0x3", name = "added", size = 24),
        detail = listOf(
            DiffDetailRow(
                kind = "new",
                new = DiffDetailRef("0x3", "ret")
            )
        )
    )
    private val removed = DiffFunction(
        status = "removed",
        name = "removed",
        blocksRemoved = 1,
        old = DiffFunctionRef(address = "0x4", name = "removed", size = 24),
        detail = listOf(
            DiffDetailRow(
                kind = "old",
                old = DiffDetailRef("0x4", "ret")
            )
        )
    )
    private val unchanged = DiffFunction(
        status = "unchanged",
        name = "same",
        matchReason = "body",
        similarity = 1.0
    )
    private val report = BuildDiffReport(
        old = oldSide,
        new = newSide,
        matched = 3,
        unchanged = 1,
        changed = 1,
        added = 1,
        removed = 1,
        totalFunctions = 4,
        functions = listOf(changed, added, removed, unchanged)
    )

    private fun content(render: BuildDiffReport? = report, dark: Boolean = true, fileKind: String = ".so") {
        compose.setContent {
            ELFTraceTheme(darkTheme = dark) {
                Surface(Modifier.fillMaxSize()) {
                    BuildDiffSheet(
                        report = render,
                        loading = false,
                        error = render?.error,
                        pickedPath = null,
                        onPickOther = {},
                        onRun = {},
                        onDismiss = {},
                        fileKind = fileKind
                    )
                }
            }
        }
    }

    @Test
    fun a_bundle_lists_functions_by_number_and_the_strings_that_changed() {
        val bundle = report.copy(
            old = oldSide.copy(path = "cache/v1.bundle", arch = "hermes v98"),
            new = newSide.copy(path = "cache/v2.bundle", arch = "hermes v99"),
            functions = listOf(changed, added.copy(new = added.new?.copy(id = 412)), removed),
            stringTable = DiffStringTable(
                added = 203, removed = 1,
                addedValues = listOf("https://api.example.com/v2/login", "isBasic"),
                removedValues = listOf("https://api.example.com/v1/login")
            )
        )
        content(bundle, dark = false, fileKind = "bundle")
        compose.onNodeWithText("new · #412").assertIsDisplayed()
        snapshot("build-diff-bundle")

        compose.onNodeWithText("Strings").performScrollTo().performClick()
        compose.onNodeWithText("1 string removed   203 added").assertIsDisplayed()
        compose.onNodeWithText("https://api.example.com/v1/login").assertIsDisplayed()
        compose.onNodeWithText("isBasic").assertIsDisplayed()
        compose.onNodeWithText("201 more are not listed.").assertIsDisplayed()
        snapshot("build-diff-bundle-strings")
    }

    @Test
    fun a_library_has_no_strings_filter() {
        content()
        compose.onAllNodesWithText("Strings").assertCountEquals(0)
    }

    @Test
    fun picking_names_the_kind_of_file() {
        content(render = null, fileKind = "bundle")
        compose.onNodeWithText("Choose bundle").assertIsDisplayed()
        snapshot("build-diff-pick-bundle")
    }

    @Test
    fun rows_show_status_similarity_and_deltas() {
        content()

        compose.onNodeWithText("Build Diff").assertIsDisplayed()
        compose.onNodeWithText("changed").assertIsDisplayed()
        compose.onNodeWithText("added").assertIsDisplayed()
        compose.onNodeWithText("removed").assertIsDisplayed()
        compose.onNodeWithText("same").assertIsDisplayed()
        compose.onNodeWithText("similar 15%   -1 call").assertIsDisplayed()
        compose.onNodeWithText("new · 0x3").assertIsDisplayed()
        compose.onNodeWithText("old · 0x4").assertIsDisplayed()
        snapshot("build-diff-rows")
    }

    @Test
    fun functions_that_share_a_name_are_separate_rows() {
        val twin = added.copy(new = added.new?.copy(address = "0x5"))
        content(report.copy(functions = listOf(added, twin)))

        compose.onNodeWithText("new · 0x3").assertIsDisplayed()
        compose.onNodeWithText("new · 0x5").assertIsDisplayed()
    }

    @Test
    fun a_changed_row_opens_its_side_by_side_listing() {
        content()

        compose.onNodeWithText("changed").performClick()

        compose.onNodeWithText("add w0, w0, #1").assertIsDisplayed()
        compose.onNodeWithText("sub sp, sp, #16").assertIsDisplayed()
        compose.onNodeWithText("0x1").assertIsDisplayed()
        compose.onNodeWithText("0x2").assertIsDisplayed()
        snapshot("build-diff-detail")
    }

    @Test
    fun loading_shows_the_spinner_instead_of_rows() {
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(Modifier.fillMaxSize()) {
                    BuildDiffSheet(
                        report = null,
                        loading = true,
                        error = null,
                        pickedPath = null,
                        onPickOther = {},
                        onRun = {},
                        onDismiss = {}
                    )
                }
            }
        }
        compose.onNodeWithText("Comparing builds").assertIsDisplayed()
        compose.onAllNodesWithText("changed").assertCountEquals(0)
        snapshot("build-diff-loading")
    }

    @Test
    fun an_error_message_replaces_the_rows() {
        content(render = BuildDiffReport(error = "the second build is not an ELF"))
        compose.onNodeWithText("the second build is not an ELF").assertIsDisplayed()
        compose.onAllNodesWithText("changed").assertCountEquals(0)
        snapshot("build-diff-error")
    }

    @Test
    fun report_without_rows_says_so() {
        content(render = BuildDiffReport(functions = emptyList()))
        compose.onNodeWithText("No function rows on this page.").assertIsDisplayed()
        snapshot("build-diff-empty")
    }

    @Test
    fun helpers_format_summary_similarity_and_sublines() {
        assertEquals("libdemo-v1.so → libdemo-v2.so   1 unchanged   1 changed   1 added   1 removed", summaryLine(report))
        assertEquals("100%", percent(1.0))
        assertEquals("15%", percent(0.15))
        assertEquals("similar 15%   -1 call", diffRowSubLine(changed))
        assertEquals("new · 0x3", diffRowSubLine(added))
        assertEquals("old · 0x4", diffRowSubLine(removed))
        assertEquals("same · 100%", diffRowSubLine(unchanged))
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
