package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.Density
import io.elftrace.app.core.models.IdentifyMatch
import io.elftrace.app.ui.screens.IdentifySheet
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.IdentifyPhase
import io.elftrace.app.viewmodel.IdentifyState
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The library function sheet in each phase; PNGs land in `app/build/reports/screenshots/`. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class IdentifySheetTest {
    @get:Rule
    val compose = createComposeRule()
    private val pressed = mutableListOf<String>()

    private val found = IdentifyState(
        visible = true,
        phase = IdentifyPhase.Ready,
        considered = 41_207,
        matches = listOf(
            IdentifyMatch(0x3F2A10, "a", "flutter::Shell::OnPlatformViewCreated(std::unique_ptr<flutter::Surface>)", "body", "flutter-arm64"),
            IdentifyMatch(0x3F2B44, "b", "flutter::Shell::~Shell()", "body", "flutter-arm64"),
            IdentifyMatch(0x71C000, "c", "SSL_do_handshake", "body", "boringssl-arm64"),
            IdentifyMatch(0x71C240, "d", "ssl_run_handshake", "calls", "boringssl-arm64"),
            IdentifyMatch(0x9A1108, "e", "operator new(unsigned long)", "body", "libcxx-ndk-arm64")
        ),
        libraries = listOf("flutter-arm64" to 17_904, "boringssl-arm64" to 212, "libcxx-ndk-arm64" to 1)
    )

    private fun show(state: IdentifyState, dark: Boolean = true, fontScale: Float = 1f) {
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme(darkTheme = dark) {
                    Surface(Modifier.fillMaxSize()) {
                        IdentifySheet(
                            state,
                            onToggle = { pressed += it },
                            onApply = { pressed += "apply" },
                            onRetry = { pressed += "retry" },
                            onHide = { pressed += "hide" }
                        )
                    }
                }
            }
        }
    }

    private fun shot(name: String) {
        val file = File("build/reports/screenshots/identify_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `matches can be read, filtered and named`() {
        show(found)
        shot("found_dark")
        compose.onNodeWithText("Flutter 17,904").performClick()
        compose.onNodeWithText("Name 5").performClick()
        assertEquals(listOf("flutter-arm64", "apply"), pressed)
        compose.onNode(hasSetTextAction()).performTextInput("handshake")
        compose.onNodeWithText("SSL_do_handshake").assertIsDisplayed()
        compose.onNodeWithText("flutter::Shell::~Shell()").assertDoesNotExist()
    }

    @Test
    fun `without any library there is nothing to name`() {
        show(found.copy(without = found.libraries.map { it.first }.toSet()), dark = false)
        shot("none_chosen_light")
        compose.onNodeWithText("Choose a library.").assertIsDisplayed()
        compose.onNodeWithText("Name").assertIsNotEnabled()
    }

    @Test
    fun `large text keeps the button in view`() {
        show(found, dark = false, fontScale = 2f)
        shot("found_light_200")
        compose.onNodeWithText("Name 5").assertIsDisplayed()
    }

    @Test
    fun `the other phases say what is going on`() {
        val shown = androidx.compose.runtime.mutableStateOf(found.copy(phase = IdentifyPhase.Searching))
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(Modifier.fillMaxSize()) { IdentifySheet(shown.value, {}, {}, { pressed += "retry" }, {}) }
            }
        }
        for ((name, phase, text) in listOf(
            Triple("searching", IdentifyPhase.Searching, "Comparing with the known libraries"),
            Triple("naming", IdentifyPhase.Naming, "Naming 5 functions"),
            Triple("named", IdentifyPhase.Named(18_117), "18,117 functions named"),
            Triple("failed", IdentifyPhase.Failed("no matching signature library"), "no matching signature library")
        )) {
            shown.value = found.copy(phase = phase)
            compose.waitForIdle()
            compose.onNodeWithText(text).assertIsDisplayed()
            shot(name)
        }
        compose.onNodeWithText("Try again").performClick()
        assertEquals(listOf("retry"), pressed)
        shown.value = IdentifyState(visible = true, phase = IdentifyPhase.Ready, considered = 412)
        compose.onNodeWithText("No known functions found").assertIsDisplayed()
        shot("nothing")
    }
}
