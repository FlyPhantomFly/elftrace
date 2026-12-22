package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.unit.Density
import io.elftrace.app.core.models.PatchIdea
import io.elftrace.app.core.models.PatchPlan
import io.elftrace.app.core.models.PatchPreview
import io.elftrace.app.ui.screens.AssembleSheet
import io.elftrace.app.ui.screens.InstructionPatchBar
import io.elftrace.app.ui.screens.PatchIdeasBar
import io.elftrace.app.ui.screens.patchPresetsFor
import io.elftrace.app.ui.screens.planNotes
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.InstructionEditorState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The Assemble dialog and the patch choices; PNGs land in `app/build/reports/screenshots/`. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-xhdpi")
class AssembleSheetTest {
    @get:Rule
    val compose = createComposeRule()

    private val plan = PatchPlan(
        address = 0x1c4b0,
        bytes = listOf(0x31, 0xc0, 0xff, 0xc0, 0x90),
        text = listOf("xor eax, eax", "inc eax", "nop"),
        replaces = listOf("call 0x24a10"),
        padding = 1
    )
    private val state = InstructionEditorState(
        visible = true,
        address = 0x1c4b0,
        text = "xor eax, eax; inc eax",
        preview = PatchPreview(plan)
    )
    private val pressed = mutableListOf<String>()

    private fun show(state: InstructionEditorState, dark: Boolean = true, fontScale: Float = 1f) {
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme(darkTheme = dark) {
                    Surface(Modifier.fillMaxSize()) {
                        AssembleSheet(
                            state = state,
                            onEdit = { pressed += it },
                            onApply = { pressed += "patch" },
                            onHide = { pressed += "hide" }
                        )
                    }
                }
            }
        }
    }

    private fun shot(name: String) {
        val file = java.io.File("build/reports/screenshots/assemble_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `the preview shows the old and the new code`() {
        show(state)
        shot("dark")
        compose.onNodeWithText("call 0x24a10").assertIsDisplayed()
        compose.onNodeWithText("31 C0 FF C0 90").assertIsDisplayed()
        compose.onNodeWithText("Patch").assertIsEnabled().performClick()
        compose.onNodeWithText("xor eax, eax; inc eax").performTextReplacement("nop")
        compose.onNodeWithContentDescription("Clear").performClick()
        assertEquals(listOf("patch", "nop", ""), pressed)
    }

    @Test
    fun `an error blocks the patch`() {
        val error = "mov x0, w1: x and w registers cannot be mixed here"
        show(state.copy(text = "mov x0, w1", preview = PatchPreview(error = error)), dark = false)
        shot("error_light")
        compose.onNodeWithText(error).assertIsDisplayed()
        compose.onNodeWithText("Patch").assertIsNotEnabled()
    }

    @Test
    @Config(qualifiers = "w360dp-h420dp-xhdpi")
    fun `large text above a keyboard keeps the buttons`() {
        show(state, fontScale = 2f)
        shot("large_text")
        compose.onNodeWithText("Patch").assertIsDisplayed()
    }

    @Test
    fun `the choices for a branch and for a call`() {
        val branch = listOf("always" to "b #0x10", "never" to "nop", "invert" to "b.ne #0x10")
        val call = listOf("skip" to "nop", "skip_false" to "mov w0, #0", "skip_true" to "mov w0, #1", "new" to "x")
        fun ideas(pairs: List<Pair<String, String>>) = pairs.map { PatchIdea(it.first, it.second) }
        compose.setContent {
            Column {
                for ((dark, scale) in listOf(true to 1f, false to 2f)) {
                    CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, scale)) {
                        ELFTraceTheme(darkTheme = dark) {
                            Surface {
                                Column {
                                    InstructionPatchBar(patchPresetsFor(false), { _, _ -> })
                                    PatchIdeasBar(ideas(branch), { idea, _ -> pressed += idea.instruction })
                                    PatchIdeasBar(ideas(call), { _, _ -> })
                                    PatchIdeasBar(emptyList(), { _, _ -> })
                                }
                            }
                        }
                    }
                }
            }
        }
        shot("ideas")
        compose.onAllNodesWithTextFirst("Invert").performClick()
        assertEquals(listOf("b.ne #0x10"), pressed)
    }

    private fun androidx.compose.ui.test.junit4.ComposeContentTestRule.onAllNodesWithTextFirst(text: String) =
        onAllNodes(androidx.compose.ui.test.hasText(text))[0]

    @Test
    fun `notes say what is easy to miss`() {
        assertEquals("The last byte is nop, to fill the space of the old instruction.", planNotes(plan))
        assertEquals(
            "Overwrites 2 instructions.",
            planNotes(plan.copy(padding = 0, replaces = listOf("ret", "nop")))
        )
        assertEquals(
            "This is the code that is there now.",
            planNotes(plan.copy(padding = 0, replaces = listOf("ret"), text = listOf("ret")))
        )
        assertNull(planNotes(plan.copy(padding = 0)))
    }
}
