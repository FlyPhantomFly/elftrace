package io.elftrace.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import io.elftrace.app.ui.screens.HermesCompactValueField
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.theme.FocusSearch
import io.elftrace.app.ui.theme.rememberReportingFieldState
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** Fields own their text; whoever wants to know it is told. */
@RunWith(RobolectricTestRunner::class)
class FieldStateTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun `a filter is typed, submitted and cleared`() {
        val state = TextFieldState()
        var submitted = 0
        compose.setContent {
            ELFTraceTheme { FilterField(state, "Search code", onSubmit = { submitted++ }) { Text("3/7") } }
        }
        val field = compose.onNodeWithContentDescription("Search code")
        compose.onNodeWithContentDescription("Clear filter").assertDoesNotExist()
        compose.onNodeWithText("3/7").assertIsDisplayed()
        field.performTextInput("open")
        assertEquals("open", state.text.toString())
        field.performImeAction()
        assertEquals(1, submitted)
        compose.onNodeWithContentDescription("Clear filter").performClick()
        assertEquals("", state.text.toString())
    }

    @Test
    fun `a holder hears each change and is not answered`() {
        val heard = mutableListOf<String>()
        var key by mutableIntStateOf(1)
        val restore = StateRestorationTester(compose)
        restore.setContent {
            ELFTraceTheme {
                Column { FilterField(rememberReportingFieldState("lib$key", key = key) { heard += it }, "Filter") }
            }
        }
        val field = compose.onNodeWithContentDescription("Filter")
        compose.waitForIdle()
        assertEquals("the first text is known already", emptyList<String>(), heard)
        field.performTextReplacement("libssl")
        compose.waitForIdle()
        restore.emulateSavedInstanceStateRestore()
        field.assertTextEquals("libssl")
        key = 2
        field.assertTextEquals("lib2")
        assertEquals(listOf("libssl"), heard)
    }

    @Test
    fun `a line break in a string survives an edit beside it`() {
        val state = TextFieldState("first\nsecond")
        compose.setContent { ELFTraceTheme { HermesCompactValueField("New value", state, isError = false) } }
        compose.onNodeWithContentDescription("New value").performTextInput("!")
        assertEquals("first\nsecond!", state.text.toString())
    }

    @Test
    fun `asking for the search again replaces the old text`() {
        val state = TextFieldState("decrypt")
        val requester = FocusRequester()
        var request by mutableIntStateOf(0)
        compose.setContent {
            ELFTraceTheme {
                FilterField(state, "Search", Modifier.focusRequester(requester))
                FocusSearch(requester, state, request)
            }
        }
        val field = compose.onNodeWithContentDescription("Search")
        field.assertIsNotFocused()
        request++
        field.assertIsFocused()
        field.performTextInput("main")
        assertEquals("main", state.text.toString())
    }

    @Test
    fun `picking rows takes the focus from the search`() {
        val picked = RowSelection<Int>()
        compose.setContent {
            ELFTraceTheme {
                Column {
                    FilterField(TextFieldState("x"), "Search")
                    SelectionBar(picked) {}
                }
            }
        }
        val field = compose.onNodeWithContentDescription("Search")
        field.performClick()
        field.assertIsFocused()
        compose.runOnIdle { picked.toggle(1) }
        field.assertIsNotFocused()
    }
}
