package io.elftrace.app.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import io.elftrace.app.core.CodeHit
import io.elftrace.app.core.CodeSearchQuery
import io.elftrace.app.core.SearchKind
import io.elftrace.app.ui.screens.SearchActions
import io.elftrace.app.ui.screens.SearchPane
import io.elftrace.app.viewmodel.CodeSearchState
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class SearchPaneTest {
    @get:Rule val compose = createComposeRule()

    private val pressed = mutableListOf<String>()
    private var query = CodeSearchQuery(kind = SearchKind.Import, text = "ptrace")
    private val found = CodeSearchState(
        query = query,
        asked = query,
        hits = listOf(
            CodeHit(0x1200, "check_debugger", 0x1234, "bl ptrace"),
            CodeHit(0x1200, "check_debugger", 0x1290, "bl ptrace"),
            CodeHit(0x5600, "Java_com_example_Guard_init", 0x5678, "bl ptrace")
        ),
        searched = 120,
        total = 480,
        running = true
    )
    private val actions = SearchActions(
        edit = { change -> query = change(query); pressed += "edit ${query.kind} ${query.text} ${query.all}" },
        start = { pressed += "start" },
        stop = { pressed += "stop" },
        open = { hit, kind -> pressed += "open %X %s".format(hit.address, kind) }
    )

    private fun pane(state: CodeSearchState, open: Boolean = true, dark: Boolean = true, scale: Float = 1f) =
        compose.show(dark, scale) { SearchPane(open, state, actions) }

    @Test
    fun `hits show by function while the search goes on and open their instruction`() {
        pane(found)
        compose.shot("code_search_dark")
        compose.onNodeWithText("Searched 120 of 480 functions, 3 places").assertIsDisplayed()
        compose.onNodeWithText("check_debugger  2").assertIsDisplayed()
        compose.onNodeWithText("Stop").performClick()
        compose.onNodeWithText("5678").performClick()
        assertEquals(listOf("stop", "open 5678 Import"), pressed)
    }

    @Test
    fun `the question is typed, its kind chosen and searched`() {
        pane(CodeSearchState())
        compose.onNodeWithText("Search").assertIsNotEnabled()
        compose.onNodeWithText("Number").performClick()
        compose.onNodeWithText("Unnamed functions too").performClick()
        compose.onNodeWithContentDescription(SearchKind.Instruction.hint).performTextReplacement("mrs")
        compose.waitForIdle()
        assertEquals(
            listOf("edit Constant ptrace false", "edit Constant ptrace true", "edit Constant mrs true"),
            pressed
        )
    }

    @Test
    fun `a finished search, a stopped one and no library say so`() {
        pane(found.copy(running = false, searched = 480, more = 12, hits = found.hits.take(1)), dark = false)
        compose.shot("code_search_light")
        compose.onNodeWithText("Searched all 480 functions, 13 places").assertIsDisplayed()
        compose.onNodeWithText("Search").performClick()
        assertEquals(listOf("start"), pressed)
    }

    @Test
    fun `without a library it says what to do`() {
        pane(CodeSearchState(), open = false, scale = 1.5f)
        compose.onNodeWithText("Open a library to search all its functions at once.").assertIsDisplayed()
    }
}
