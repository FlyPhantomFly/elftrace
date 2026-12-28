package io.elftrace.app.ui

import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.elftrace.app.core.models.LoadedPlugin
import io.elftrace.app.core.models.PluginManifest
import io.elftrace.app.ui.screens.PluginCard
import io.elftrace.app.ui.theme.ELFTraceTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class PluginRemoveTest {
    @get:Rule
    val compose = createComposeRule()

    private var removed = 0

    private fun show() {
        val plugin = LoadedPlugin(
            manifest = PluginManifest(id = "a1", name = "Custom: Root probe"),
            rawJson = "{}"
        )
        compose.setContent {
            ELFTraceTheme {
                PluginCard(
                    plugin = plugin,
                    isExpanded = false,
                    onToggleExpand = {},
                    onRemove = { removed++ },
                    onJumpToAddress = { _, _, _ -> },
                    onApplyPatch = {},
                    onPatchAll = {}
                )
            }
        }
    }

    @Test
    fun `the delete icon asks by name and Cancel keeps the plugin`() {
        show()
        compose.onNodeWithContentDescription("Remove custom plugin").performClick()
        compose.onNodeWithText("Are you sure you want to delete Root probe?").assertExists()
        assertEquals("nothing is removed before the answer", 0, removed)
        compose.onNodeWithText("Cancel").performClick()
        compose.onNodeWithText("Are you sure you want to delete Root probe?").assertDoesNotExist()
        assertEquals(0, removed)
    }

    @Test
    fun `Delete removes the plugin once`() {
        show()
        compose.onNodeWithContentDescription("Remove custom plugin").performClick()
        compose.onNodeWithText("Delete").performClick()
        compose.onNodeWithText("Are you sure you want to delete Root probe?").assertDoesNotExist()
        assertEquals(1, removed)
    }
}
