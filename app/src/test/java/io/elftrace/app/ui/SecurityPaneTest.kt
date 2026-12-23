package io.elftrace.app.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.elftrace.app.core.models.EntropyReport
import io.elftrace.app.core.models.SectionEntropy
import io.elftrace.app.core.models.SecurityFinding
import io.elftrace.app.core.models.SecurityReport
import io.elftrace.app.core.models.SecurityScan
import io.elftrace.app.ui.screens.SecurityPane
import io.elftrace.app.viewmodel.Loadable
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
class SecurityPaneTest {
    @get:Rule val compose = createComposeRule()

    private val pressed = mutableListOf<Any>()
    private val report = SecurityReport(
        SecurityScan(
            listOf(
                SecurityFinding("Anti-Debug", "TracerPid Check", 0x1A2B0, 0x1A2B0, "TracerPid", "High", "Process status check used to detect attach of debuggers (GDB/LLDB)"),
                SecurityFinding("Root Detection", "SuperUser Binary Check", 0, 0x9F00, "/system/bin/su", "Medium", "Standard Android root verification path")
            )
        ),
        EntropyReport(
            6.42, false,
            listOf(
                SectionEntropy(".text", 0x2000, 412_000, 6.31, true),
                SectionEntropy(".packed", 0x90000, 88_000, 7.98, is_high_entropy = true)
            )
        )
    )

    private fun pane(state: Loadable<SecurityReport>, open: Boolean = true, dark: Boolean = true, scale: Float = 1f) =
        compose.show(dark, scale) { SecurityPane(open, state, { pressed += "retry" }, { pressed += it }) }

    @Test
    fun `findings and sections lead to their bytes`() {
        pane(Loadable(report))
        compose.shot("security_dark")
        compose.onNodeWithText("Does not look packed").assertIsDisplayed()
        compose.onNodeWithText("TracerPid Check").performClick()
        compose.onNodeWithText("SuperUser Binary Check").performClick()
        compose.onNodeWithText(".packed").performClick()
        assertEquals("no address, nowhere to go", listOf<Any>(0x1A2B0L, 0x90000L), pressed)
    }

    @Test
    fun `it stays readable in large text`() {
        pane(Loadable(report.copy(entropy = report.entropy.copy(is_likely_packed = true))), dark = false, scale = 2f)
        compose.shot("security_light_200")
        compose.onNodeWithText("Looks packed or encrypted").assertIsDisplayed()
    }

    @Test
    fun `a failure can be tried again`() {
        pane(Loadable(error = "The library could not be checked"))
        compose.onNodeWithText("Try Again").performClick()
        assertEquals(listOf<Any>("retry"), pressed)
    }

    @Test
    fun `without a library it says what it is for`() {
        pane(Loadable(), open = false)
        compose.onNodeWithText("Open a library", substring = true).assertIsDisplayed()
    }
}
