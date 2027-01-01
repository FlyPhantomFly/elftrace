package io.elftrace.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.components.HistoryButtons
import io.elftrace.app.ui.theme.ChoiceChip
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.OverflowAction
import io.elftrace.app.ui.theme.OverflowMenu
import io.elftrace.app.ui.theme.SheetActionTile
import io.elftrace.app.ui.theme.ThemedSwitch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** TalkBack and touch target checks for the shared controls and list rows. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class AccessibilityTest {
    @get:Rule
    val compose = createComposeRule()

    private fun dp(px: Float): Float = px / compose.density.density

    @Test
    fun `list rows keep a 48 dp target and shrink in the compact density`() {
        var compact by mutableStateOf(false)
        compose.setContent {
            ELFTraceTheme(compactRows = compact) {
                FlatRow(onClick = {}, onClickLabel = "Open", onLongClick = {}, onLongClickLabel = "Select") {
                    Text("A row")
                }
            }
        }
        val normal = compose.onNodeWithText("A row").fetchSemanticsNode().boundsInRoot
        assertTrue("normal row height ${dp(normal.height)}", dp(normal.height) >= 47.5f)
        compose.runOnIdle { compact = true }
        val short = compose.onNodeWithText("A row").fetchSemanticsNode().boundsInRoot
        assertTrue("compact row height ${dp(short.height)}", dp(short.height) < dp(normal.height))
        assertTrue("compact row height ${dp(short.height)}", dp(short.height) >= 35.5f)
    }

    @Test
    fun `long press has a name for TalkBack`() {
        compose.setContent {
            ELFTraceTheme {
                FlatRow(onClick = {}, onClickLabel = "Open", onLongClick = {}, onLongClickLabel = "Select") {
                    Text("Row with long press")
                }
            }
        }
        val node = compose.onNodeWithText("Row with long press").fetchSemanticsNode()
        val action = node.config.getOrNull(SemanticsActions.OnLongClick)
        assertTrue("long click action is present", action != null)
        assertEquals("Select", action?.label)
    }

    @Test
    fun `shared controls offer 48 dp targets`() {
        compose.setContent {
            ELFTraceTheme {
                Column(Modifier.fillMaxWidth()) {
                    ChoiceChip("Chip", selected = true, onClick = {})
                    DialogTextButton("Action", onClick = {})
                    ThemedSwitch(checked = true, onCheckedChange = {}, contentDescription = "Switch")
                    OverflowMenu(listOf(OverflowAction("More") {}), contentDescription = "More actions")
                    SheetActionTile("Tile", Icons.Default.Build, onClick = {})
                    FilterField(TextFieldState(), "Filter")
                }
            }
        }
        for (text in listOf("Chip", "Action", "Tile")) {
            val bounds = compose.onNodeWithText(text).fetchSemanticsNode().boundsInRoot
            assertTrue("$text height ${dp(bounds.height)}", dp(bounds.height) >= 47.5f)
        }
        for (description in listOf("Switch", "More actions")) {
            val bounds = compose.onNodeWithContentDescription(description).fetchSemanticsNode().boundsInRoot
            assertTrue("$description height ${dp(bounds.height)}", dp(bounds.height) >= 47.5f)
        }
        val filter = compose.onNodeWithContentDescription("Filter").fetchSemanticsNode().boundsInRoot
        assertTrue("filter height ${dp(filter.height)}", dp(filter.height) >= 47.5f)
    }

    @Test
    fun `back and forward history buttons have 48 dp targets and action names`() {
        compose.setContent {
            ELFTraceTheme {
                HistoryButtons(
                    canBack = true,
                    canForward = true,
                    recent = { emptyList() },
                    onBack = {},
                    onForward = {},
                    onOpen = {}
                )
            }
        }
        for (description in listOf("Back to previous function", "Forward to the next function")) {
            val node = compose.onNodeWithContentDescription(description)
                .assertHasClickAction()
                .fetchSemanticsNode()
            val parent = node.parent?.boundsInRoot ?: node.boundsInRoot
            assertTrue("$description target ${dp(parent.height)}", dp(parent.height) >= 47.5f)
        }
    }
}
