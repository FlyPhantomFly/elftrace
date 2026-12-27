package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.unit.Density
import io.elftrace.app.core.InputShelf
import io.elftrace.app.core.db.KIND_HERMES
import io.elftrace.app.core.db.SessionNotes
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.ui.screens.RecentFilesActions
import io.elftrace.app.ui.screens.RecentFilesSheet
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.NoteKind
import io.elftrace.app.viewmodel.RecentFile
import io.elftrace.app.viewmodel.RecentFilesState
import io.elftrace.app.viewmodel.RecentQuestion
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The Recent Files sheet and its questions; PNGs land in `app/build/reports/screenshots/`. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h720dp-xhdpi")
class RecentFilesSheetTest {
    @get:Rule
    val compose = createComposeRule()
    private val pressed = mutableListOf<String>()
    private val now = 1_800_000_000_000L
    private val hour = 3_600_000L

    private fun file(
        name: String, ago: Long, size: Long, names: Int = 0, marks: Int = 0, patches: Int = 0, script: Boolean = false,
        pinned: Boolean = false, label: String = "", copy: Boolean = true, open: Boolean = false, kind: String = "elf"
    ) = RecentFile(
        SessionNotes(
            SessionRecord(name, "/x/$name", name, now - ago, pinned = pinned, label = label, kind = kind, size = size),
            names, marks, patches
        ),
        hasCopy = copy, open = open, hasScript = script
    )

    private val pinned =
        file("index.android.bundle", 26 * hour, 15_663_592, pinned = true, label = "Shop 4.2", kind = KIND_HERMES)
    private val open = file("libflutter.so", 0, 11_400_000, names = 21_548, marks = 2, open = true)
    private val lost = file("libsecurity_guard.so", 72 * hour, 812_000, names = 12, patches = 1, copy = false)
    private val state = RecentFilesState(
        visible = true,
        files = listOf(pinned, open, file("libnative_rt.so", 3 * hour, 5_724_840), lost),
        usage = InputShelf.Usage(32_788_432, 5_724_840)
    )

    private val actions = object : RecentFilesActions {
        override fun open(session: SessionRecord) { pressed += "open ${session.title}" }
        override fun togglePin(file: RecentFile) { pressed += "pin ${file.session.title}" }
        override fun export(file: RecentFile) { pressed += "export ${file.session.title}" }
        override fun ask(question: RecentQuestion) { pressed += question::class.simpleName.orEmpty() }
        override fun rename(file: RecentFile, label: String) { pressed += "rename $label" }
        override fun confirm(question: RecentQuestion) { pressed += "confirm" }
        override fun dismissQuestion() { pressed += "cancel" }
        override fun hide() { pressed += "hide" }
        override fun pickNotes() { pressed += "pick notes" }
        override fun carryOver(file: RecentFile) { pressed += "carry ${file.session.title}" }
    }

    private fun show(state: RecentFilesState, dark: Boolean = true, fontScale: Float = 1f) {
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme(darkTheme = dark) {
                    Surface(Modifier.fillMaxSize()) { RecentFilesSheet(state, actions, now) }
                }
            }
        }
    }

    private fun shot(name: String) {
        val file = File("build/reports/screenshots/recent_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `files open, pin and offer what applies to them`() {
        show(state)
        shot("list_dark")
        compose.onNodeWithText("Shop 4.2", substring = true).assertHasClickAction().performClick()
        compose.onNodeWithText("No copy here", substring = true).assertHasNoClickAction()
        compose.onNodeWithText("Open now", substring = true).assertHasNoClickAction()
        compose.onNodeWithContentDescription("Pin libnative_rt.so").performClick()
        compose.onNodeWithContentDescription("Pin libsecurity_guard.so").assertIsNotEnabled()
        compose.onNodeWithContentDescription("Actions for libflutter.so").performClick()
        compose.onNodeWithText("Clear 1 patch").assertDoesNotExist()
        compose.onNodeWithText("Remove").assertIsNotEnabled()
        compose.onNodeWithText("Clear 21,548 names").performClick()
        compose.onNodeWithText("Free 5.5 MB").performClick()
        assertEquals(listOf("open Shop 4.2", "pin libnative_rt.so", "Clear", "FreeSpace"), pressed)
    }

    @Test
    fun `kept Il2Cpp names are shown and can be cleared`() {
        show(state.copy(files = listOf(file("libil2cpp.so", hour, 67_833_896, script = true))))
        compose.onNodeWithText("Il2Cpp names", substring = true).assertIsDisplayed()
        compose.onNodeWithContentDescription("Actions for libil2cpp.so").performClick()
        compose.onNodeWithText("Clear Il2Cpp names").performClick()
        assertEquals(listOf("Clear"), pressed)
    }

    @Test
    fun `light, with the outcome of an export`() {
        show(state.copy(message = "Saved to Download/libflutter.so.notes.json"), dark = false)
        shot("list_light")
        compose.onNodeWithText("Saved to", substring = true).assertIsDisplayed()
    }

    @Test
    fun `large text keeps the buttons`() {
        show(state, fontScale = 2f)
        shot("list_200")
        compose.onNodeWithText("Close").assertIsDisplayed()
    }

    @Test
    fun `nothing opened yet`() {
        show(RecentFilesState(visible = true))
        compose.onNodeWithText("Files you open are listed here.").assertIsDisplayed()
        compose.onNodeWithText("Free", substring = true).assertDoesNotExist()
    }

    @Test
    fun `a question says what is lost`() {
        show(state.copy(question = RecentQuestion.Remove(lost)), dark = false)
        shot("remove_light")
        compose.onNodeWithText("deletes its 12 names and 1 patch, for good", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Cancel").performClick()
        compose.onNodeWithText("Remove").performClick()
        assertEquals(listOf("cancel", "confirm"), pressed)
    }

    @Test
    fun `clearing names mentions the library functions`() {
        show(state.copy(question = RecentQuestion.Clear(open, NoteKind.NAMES)))
        shot("clear_dark")
        compose.onNodeWithText("Clear 21,548 names?").assertIsDisplayed()
    }

    @Test
    fun `a file gets a name`() {
        show(state.copy(question = RecentQuestion.Rename(pinned)))
        shot("rename_dark")
        compose.onNode(hasSetTextAction()).performTextReplacement("Shop 4.3")
        compose.onAllNodes(androidx.compose.ui.test.hasText("Rename") and androidx.compose.ui.test.hasClickAction())[0].performClick()
        assertEquals(listOf("rename Shop 4.3"), pressed)
    }

    @Test
    fun `import notes opens the picker from the list`() {
        show(state)
        compose.onNodeWithText("Import notes").performClick()
        assertEquals("pick notes", pressed.last())
    }

    @Test
    fun `notes are imported after a preview of what changes`() {
        val notes = io.elftrace.app.viewmodel.NotesImport.parse(
            """{"format":"elftrace-notes","version":1,"file":"libflutter.so","sha256":"${"b".repeat(64)}",
            "names":[{"address":"0x10","name":"verify"},{"address":"0x20","name":"init"}],"bookmarks":[],"patches":[]}"""
        )
        val plan = io.elftrace.app.viewmodel.NotesImport.plan(
            notes, true, listOf(io.elftrace.app.core.db.RenameRecord("b".repeat(64), 0x10, "check")), emptyList(), emptyList()
        )
        show(state.copy(question = RecentQuestion.Import(plan)))
        compose.onNodeWithText("Import notes for libflutter.so?").assertExists()
        compose.onNodeWithText("0x10  check → verify", substring = true).assertExists()
        shot("import_preview_dark")
        compose.onNodeWithText("Merge").performClick()
        assertEquals("confirm", pressed.last())
    }
}
