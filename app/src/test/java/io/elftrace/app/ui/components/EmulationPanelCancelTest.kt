package io.elftrace.app.ui.components

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.elftrace.app.core.models.EmuArch
import io.elftrace.app.core.models.EmulationReport
import io.elftrace.app.ui.theme.ELFTraceTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/** The Emulate panel shows elapsed time and a Cancel button while a run is in flight. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class EmulationPanelCancelTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun a_running_run_shows_elapsed_time_and_a_cancel_button() {
        var canceled = false
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(Modifier.fillMaxSize()) {
                    EmulationPanel(
                        address = 0x1234,
                        name = "target",
                        arch = EmuArch.AARCH64,
                        // The call never finishes in this test.
                        emulate = { _, _, _ -> },
                        onCancel = { canceled = true },
                        showContext = false
                    )
                }
            }
        }

        compose.onNodeWithText("Run").performClick()

        compose.onAllNodesWithText("Running", substring = true).assertCountEquals(2)
        compose.onNodeWithText("Cancel").assertIsDisplayed()
        compose.onNodeWithText("Cancel").performClick()
        assertTrue(canceled)
    }

    @Test
    fun the_cancel_button_disappears_when_the_run_ends() {
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(Modifier.fillMaxSize()) {
                    EmulationPanel(
                        address = 0x1234,
                        name = "target",
                        arch = EmuArch.AARCH64,
                        emulate = { _, _, done -> done(EmulationReport(function = 0x1234)) },
                        showContext = false
                    )
                }
            }
        }

        compose.onNodeWithText("Run").performClick()
        compose.waitUntil(5_000) {
            compose.onAllNodesWithText("Emulation Result").fetchSemanticsNodes().isNotEmpty()
        }
        compose.onAllNodesWithText("Running", substring = true).assertCountEquals(0)
        assertEquals(0, compose.onAllNodesWithText("Cancel").fetchSemanticsNodes().size)
    }
}
