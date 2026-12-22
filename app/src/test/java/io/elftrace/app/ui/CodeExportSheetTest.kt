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
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import io.elftrace.app.core.ExportFormat
import io.elftrace.app.core.ExportOptions
import io.elftrace.app.core.ExportProgress
import io.elftrace.app.core.ExportScope
import io.elftrace.app.core.models.CodeExportError
import io.elftrace.app.core.models.CodeExportSummary
import io.elftrace.app.ui.screens.CodeExportSheet
import io.elftrace.app.ui.screens.elapsed
import io.elftrace.app.ui.screens.exportResultLine
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.CodeExportState
import io.elftrace.app.viewmodel.ExportPhase
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The export sheet in each phase; PNGs land in `app/build/reports/screenshots/`. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class CodeExportSheetTest {
    @get:Rule
    val compose = createComposeRule()

    private val choose = CodeExportState(
        visible = true,
        functionName = "Java_com_example_wallet_crypto_Vault_unseal",
        options = ExportOptions(scope = ExportScope.Callees, depth = 2, title = "libwallet.so"),
        count = 1284
    )
    private var options = choose.options
    private val pressed = mutableListOf<String>()

    private fun show(state: CodeExportState, dark: Boolean = true, fontScale: Float = 1f) {
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme(darkTheme = dark) {
                    Surface(Modifier.fillMaxSize()) {
                        CodeExportSheet(
                            state = state,
                            onChoose = { options = it(options) },
                            onStart = { pressed += "start" },
                            onCancel = { pressed += "cancel" },
                            onAgain = { pressed += "again" },
                            onHide = { pressed += "hide" }
                        )
                    }
                }
            }
        }
    }

    private fun shot(name: String) {
        val file = File("build/reports/screenshots/code_export_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `the choices change the options`() {
        show(choose)
        shot("choose_dark")
        compose.onNodeWithText("This function and its calls").assertIsSelected()
        compose.onNodeWithText("3 deep").performClick()
        assertEquals(3, options.depth)
        compose.onNodeWithText("All functions").performClick()
        assertEquals(ExportScope.All, options.scope)
        compose.onNodeWithText("JSON project").performScrollTo().performClick()
        assertEquals(ExportFormat.Json, options.format)
        compose.onNodeWithText("Quick").performScrollTo().performClick()
        assertEquals(true, options.quick)
        compose.onNodeWithText("Export").performClick()
        assertEquals(listOf("start"), pressed)
    }

    @Test
    fun `a bundle exports JavaScript and can add a source map`() {
        val bundle = choose.copy(
            functionName = "checkSubscription",
            options = choose.options.copy(bundle = true, sourceMap = true, title = "index.android.bundle")
        )
        options = bundle.options
        show(bundle)
        shot("bundle_dark")
        compose.onNodeWithText("JavaScript").assertIsDisplayed()
        compose.onNodeWithText("This function and its closures").assertIsSelected()
        compose.onNodeWithText("Ghidra").assertDoesNotExist()
        compose.onNodeWithText("All named functions").assertDoesNotExist()
        compose.onNodeWithText("Source map").performScrollTo().performClick()
        assertEquals(false, options.sourceMap)
    }

    @Test
    fun `light and counting`() {
        show(choose.copy(count = null, options = choose.options.copy(scope = ExportScope.All)), dark = false)
        shot("choose_light")
        compose.onNodeWithText("Export").assertIsDisplayed()
    }

    @Test
    fun `large text keeps the buttons on screen`() {
        show(choose, fontScale = 2f)
        shot("choose_large_text")
        compose.onNodeWithText("Export").assertIsDisplayed()
        compose.onNodeWithText("Quick").performScrollTo().assertIsDisplayed()
    }

    @Test
    @Config(qualifiers = "w800dp-h360dp-land-xhdpi")
    fun `landscape keeps the buttons on screen`() {
        show(choose)
        shot("choose_landscape")
        compose.onNodeWithText("Export").assertIsDisplayed()
    }

    @Test
    fun `an error in the count blocks the export`() {
        show(choose.copy(count = null, countError = "0x10 is not a function of this library"))
        compose.onNodeWithText("0x10 is not a function of this library").assertIsDisplayed()
        compose.onNodeWithText("Export").assertIsNotEnabled()
    }

    @Test
    fun `a running export shows how far it is`() {
        show(choose.copy(phase = ExportPhase.Running(ExportProgress(312, 1284, "vault_derive_key"), 75)))
        shot("running")
        compose.onNodeWithText("312 of 1,284").assertIsDisplayed()
        compose.onNodeWithText("1:15").assertIsDisplayed()
        compose.onNodeWithText("Cancel").performClick()
        compose.onNodeWithText("Hide").performClick()
        assertEquals(listOf("cancel", "hide"), pressed)
    }

    @Test
    fun `a finished export says where it is and what is missing`() {
        val summary = CodeExportSummary(
            functions = 1284, decompiled = 1282, failed = 22, bytes = 4_404_019, stopped = "size",
            errors = List(20) { CodeExportError("sub_%08X".format(it), "0x%x".format(it), "no code at this address") }
        )
        show(choose.copy(phase = ExportPhase.Done("Download/libwallet.so.c", summary)), dark = false)
        shot("done")
        compose.onNodeWithText("Download/libwallet.so.c").assertIsDisplayed()
        compose.onNodeWithText("1,282 functions, 4.2 MB").assertIsDisplayed()
        compose.onNode(hasText("2 more; each is noted in the file.")).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Export more").performClick()
        assertEquals(listOf("again"), pressed)
    }

    @Test
    fun `sizes and times read well`() {
        assertEquals("1 function, 900 B", exportResultLine(1, 900))
        assertEquals("2 functions, 12 KB", exportResultLine(2, 12_000))
        assertEquals("0:05", elapsed(5))
    }
}
