package io.elftrace.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import io.elftrace.app.core.models.EmuFault
import io.elftrace.app.core.models.EmuImportCall
import io.elftrace.app.core.models.EmulationReport
import io.elftrace.app.ui.components.EarlierRuns
import io.elftrace.app.ui.components.RunActions
import io.elftrace.app.ui.components.RunComparison
import io.elftrace.app.viewmodel.EmulationForm
import io.elftrace.app.viewmodel.SavedRun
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
class EmulationRunsViewTest {
    @get:Rule val compose = createComposeRule()

    private val pressed = mutableListOf<String>()
    private val before = SavedRun(
        1, 0x6d4, EmulationForm(args = "0x10, 3", stackString = "secret"), false,
        EmulationReport(function = 0x6d4, returned = true, return_value = 0, imports_called = listOf(EmuImportCall("strcmp", 1))),
        1_700_000_000_000
    )
    private val after = SavedRun(
        2, 0x6d4, EmulationForm(args = "0x10, 3", stackString = "secret"), false,
        EmulationReport(function = 0x6d4, returned = true, return_value = 1, imports_called = listOf(EmuImportCall("strcmp", 1))),
        1_700_000_600_000
    )
    private val faulted = SavedRun(
        3, 0x6d4, EmulationForm(args = "0"), false,
        EmulationReport(function = 0x6d4, stop_reason = "fault", fault = EmuFault("read", 0)),
        1_700_000_900_000
    )
    private val actions = RunActions(
        load = { pressed += "load ${it.id}" },
        again = { pressed += "again ${it.id}" },
        pick = { pressed += "pick ${it.id}" },
        compare = { pressed += "compare" },
        remove = { pressed += "forget ${it.id}" }
    )

    @Test
    fun `earlier runs are run again, loaded and picked for a comparison`() {
        compose.show { EarlierRuns(listOf(faulted, after, before), listOf(2L, 1L), actions) }
        compose.shot("earlier_runs_dark")
        compose.onNodeWithText("EARLIER RUNS  3").assertIsDisplayed()
        compose.onNodeWithText("(0)", substring = true).assertIsDisplayed()
        compose.onAllNodesWithText("Run")[0].performClick()
        compose.onNodeWithText("(0)", substring = true).performClick()
        compose.onNodeWithText("(0)", substring = true).performTouchInput { longClick() }
        compose.onNodeWithText("Compare").performClick()
        compose.onAllNodesWithText("Forget")[2].performClick()
        assertEquals(listOf("again 3", "pick 3", "load 3", "compare", "forget 1"), pressed)
    }

    @Test
    fun `two runs side by side mark what changed`() {
        compose.show(dark = false) { Column { RunComparison(before, after) { pressed += "back" } } }
        compose.shot("run_comparison_light")
        compose.onNodeWithText("1 line differs.").assertIsDisplayed()
        compose.onNodeWithText("0x1 (1)").assertIsDisplayed()
        compose.onNodeWithText("Back").performClick()
        assertEquals(listOf("back"), pressed)
    }
}
