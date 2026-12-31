package io.elftrace.app.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import io.elftrace.app.core.Message
import io.elftrace.app.ui.components.MessageBar
import io.elftrace.app.ui.theme.ELFTraceTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
class MessageBarTest {
    @get:Rule
    val compose = createComposeRule()

    /** A short screen with large text: the message scrolls, its buttons stay. */
    @Test
    @Config(qualifiers = "w640dp-h320dp", fontScale = 2f)
    fun aLongMessageScrollsAndKeepsItsButtons() {
        val text = "Error: " + "the engine could not read this part of the file. ".repeat(30)
        compose.setContent { ELFTraceTheme { MessageBar(Message(1, text, error = true)) {} } }
        compose.onNode(hasScrollAction()).assertExists()
        compose.onNodeWithContentDescription("Dismiss").assertIsDisplayed()
        compose.onNodeWithText("Copy").assertIsDisplayed()
    }
}
