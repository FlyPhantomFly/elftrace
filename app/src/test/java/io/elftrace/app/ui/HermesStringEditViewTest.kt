package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.HermesString
import io.elftrace.app.core.models.HermesStringPreview
import io.elftrace.app.core.models.HermesStringUse
import io.elftrace.app.ui.screens.HermesStringEditView
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.HermesStringEditState
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The edit view of the string table; PNGs land in `app/build/reports/screenshots/`. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-xhdpi")
class HermesStringEditViewTest {
    @get:Rule
    val compose = createComposeRule()

    private val edited = HermesStringEditState(
        string = HermesString(id = 1204, value = "isPremium", identifier = true),
        text = "isBasic",
        preview = HermesStringPreview(
            from = "isPremium", to = "isBasic", identifier = true, uses = 73, functions = 2,
            places = listOf(
                HermesStringUse(311, "checkSubscription", 0x1c, "GetById r2, r1, 4, \"isPremium\"", "GetById r2, r1, 4, \"isBasic\""),
                HermesStringUse(978, "render", 0x84, "PutNewOwnById r5, r0, \"isPremium\"", "PutNewOwnById r5, r0, \"isBasic\"")
            ),
            notes = listOf(
                "A property or variable name: it changes on every object, also on those of React Native " +
                    "and of native modules, which keep the old name."
            )
        )
    )
    private val pressed = mutableListOf<String>()

    private fun show(state: HermesStringEditState, dark: Boolean = true, fontScale: Float = 1f) {
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme(darkTheme = dark) {
                    Surface(Modifier.fillMaxSize()) {
                        HermesStringEditView(
                            state = state,
                            onText = {},
                            onBack = { pressed += "back" },
                            onXrefs = { pressed += "xrefs" },
                            onPatch = { pressed += "patch" },
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                }
            }
        }
    }

    private fun shot(name: String) {
        val file = File("build/reports/screenshots/hermes_string_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `an edit shows each line before and after`() {
        show(edited)
        shot("dark")
        compose.onNodeWithText("73 USES IN 2 FUNCTIONS").assertIsDisplayed()
        compose.onNodeWithText("→ GetById r2, r1, 4, \"isBasic\"").assertIsDisplayed()
        compose.onNodeWithText("property name").assertIsDisplayed()
        compose.onNodeWithText("71 more").assertIsDisplayed()
        compose.onNodeWithText("Patch String").performClick()
        compose.onNodeWithText("XREFs").performClick()
        compose.onNodeWithContentDescription("Back to the string table").performClick()
        assertEquals(listOf("patch", "xrefs", "back"), pressed)
    }

    @Test
    fun `an unchanged text has nothing to patch`() {
        show(edited.copy(text = "isPremium"), dark = false)
        shot("light")
        compose.onNodeWithText("Patch String").assertIsNotEnabled()
        compose.onAllNodesWithText("→", substring = true).assertCountEquals(0)
    }

    @Test
    fun `large text keeps the buttons`() {
        show(edited, fontScale = 2f)
        shot("large")
        compose.onNodeWithText("Patch String").assertIsDisplayed()
        compose.onNodeWithText("XREFs").assertIsDisplayed()
    }

    @Test
    fun `the first scan says what it does`() {
        show(edited.copy(preview = null, checking = true))
        shot("scanning")
        compose.onNodeWithText("Scanning function bytecode").assertIsDisplayed()
        compose.onNodeWithText("Patch String").assertIsEnabled()
    }

    @Test
    fun `a refusal is shown under the field`() {
        show(edited.copy(refusal = "patch string 1204: the table is damaged"))
        shot("refused")
        compose.onNodeWithText("patch string 1204: the table is damaged").assertIsDisplayed()
    }

    private fun androidx.compose.ui.test.SemanticsNodeInteractionCollection.assertCountEquals(count: Int) =
        assertEquals(count, fetchSemanticsNodes().size)
}
