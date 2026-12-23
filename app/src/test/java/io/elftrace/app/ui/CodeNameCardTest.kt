package io.elftrace.app.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import io.elftrace.app.core.models.XRefItem
import io.elftrace.app.ui.screens.CodeNameActions
import io.elftrace.app.ui.screens.CodeNameCard
import io.elftrace.app.viewmodel.CodeName
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** What can be done with a function named in the code. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-xhdpi")
class CodeNameCardTest {
    @get:Rule val compose = createComposeRule()

    private val done = mutableListOf<Any>()
    private val name = CodeName(0x384F00, "_ZN6ghidra17RuleMultiCollapse7applyOpEPNS_7PcodeOpERNS_8FuncdataE")
    private val use = XRefItem(0x1100, 0x384F00, "Call", "bl 0x384f00", "caller")
    private val actions = CodeNameActions(
        open = { done += "open" }, rename = { done += "name $it" }, findUses = { done += "find" },
        openUse = { done += it }, note = { done += "note $it" }, close = { done += "close" }
    )

    private fun card(current: Boolean = false, note: String = "", uses: List<XRefItem>? = null, dark: Boolean = true, scale: Float = 1f) =
        compose.show(dark, scale) { CodeNameCard(name, current, note, uses, actions) }

    @Test
    fun `open, uses and a new name`() {
        card(uses = listOf(use))
        compose.shot("name_actions_dark")
        compose.onNodeWithText("Open").performClick()
        compose.onNodeWithText("Find Uses").performClick()
        compose.shot("name_uses_dark")
        compose.onNodeWithText("caller").performClick()
        compose.onNodeWithText("Back").performClick()
        compose.onNodeWithText("Rename").performClick()
        compose.onNodeWithText("Save").assertIsNotEnabled()
        compose.onNode(hasSetTextAction()).performTextReplacement(" apply ")
        compose.onNodeWithText("Save").performClick()
        assertEquals(listOf("open", "find", use, "name apply"), done)
    }

    @Test
    fun `a note is shown, changed and cleared`() {
        card(current = true, note = "Checks the licence. Returns 1 when it is valid.", dark = false, scale = 2f)
        compose.shot("name_note_light_200")
        compose.onNodeWithText("Open").assertDoesNotExist()
        compose.onNodeWithText("Edit Note").performClick()
        compose.onNodeWithText("Clear the text to remove the note.").assertIsDisplayed()
        compose.onNode(hasSetTextAction()).performTextReplacement("")
        compose.onNodeWithText("Save").performClick()
        assertEquals(listOf("note "), done)
    }

    @Test
    fun `nothing uses it`() {
        card(uses = emptyList())
        compose.onNodeWithText("Find Uses").performClick()
        compose.onNodeWithText("Nothing in this library uses it directly.").assertIsDisplayed()
    }
}
