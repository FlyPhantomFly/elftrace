package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.ui.screens.CarryOverActions
import io.elftrace.app.ui.screens.CarryOverSheet
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.CarryMatch
import io.elftrace.app.viewmodel.CarryOverState
import io.elftrace.app.viewmodel.CarryPlan
import io.elftrace.app.viewmodel.Confidence
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The carry-over sheet: the offer, the list of matches and the choice. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class CarryOverSheetTest {
    @get:Rule val compose = createComposeRule()
    private val pressed = mutableListOf<String>()
    private val from = SessionRecord("o".repeat(64), "/x/libx.so", "libx.so", 0, label = "4.1")
    private val actions = object : CarryOverActions {
        override fun compare(state: CarryOverState.Offer) { pressed += "compare" }
        override fun toggle(index: Int) { pressed += "toggle $index" }
        override fun chooseAll(all: Boolean) { pressed += "all $all" }
        override fun apply() { pressed += "apply" }
        override fun dismiss() { pressed += "dismiss" }
    }

    private fun show(state: CarryOverState) = compose.setContent {
        ELFTraceTheme(darkTheme = true) { Surface(Modifier.fillMaxSize()) { CarryOverSheet(state, actions) } }
    }

    @Test
    fun `the offer compares on request`() {
        show(CarryOverState.Offer(from))
        compose.onNodeWithText("An earlier libx.so has names or bookmarks", substring = true).assertExists()
        compose.onNodeWithText("Compare").performClick()
        assertEquals(listOf("compare"), pressed)
    }

    @Test
    fun `matches are listed with how sure each is and only chosen ones apply`() {
        val plan = CarryPlan(
            listOf(
                CarryMatch(CarryMatch.Kind.NAME, 0x1000, 0x1100, "check_signature", target = "sub_1100", confidence = Confidence.HIGH, similarity = 1.0),
                CarryMatch(CarryMatch.Kind.BOOKMARK, 0x2010, 0x2200, "inside verify", "decrypts here", "sub_2200", Confidence.MEDIUM, 0.92, movedToStart = true),
                CarryMatch(CarryMatch.Kind.NAME, 0x3000, 0x3300, "parse", target = "sub_3300", confidence = Confidence.LOW, similarity = 0.55)
            ),
            unmatched = 1, already = 0, patches = 2
        )
        show(CarryOverState.Ready(from, plan, setOf(0, 1)))
        compose.onNodeWithText("2 patches not carried: the bytes differ", substring = true).assertExists()
        compose.onNodeWithText("Unsure 55%").assertExists()
        compose.onNodeWithText("(start of the changed function)", substring = true).assertExists()
        compose.onNodeWithText("parse").performClick()
        compose.onNodeWithText("Carry over 2").performClick()
        assertEquals(listOf("toggle 2", "apply"), pressed)
        val file = File("build/reports/screenshots/carry_over_dark.png").apply { parentFile?.mkdirs() }
        file.outputStream().use { compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun `nothing chosen cannot be applied`() {
        val plan = CarryPlan(
            listOf(CarryMatch(CarryMatch.Kind.NAME, 1, 2, "a", target = "b", confidence = Confidence.LOW, similarity = 0.5)),
            0, 0, 0
        )
        show(CarryOverState.Ready(from, plan, emptySet()))
        compose.onNodeWithText("Carry over 0").assertIsNotEnabled()
    }
}
