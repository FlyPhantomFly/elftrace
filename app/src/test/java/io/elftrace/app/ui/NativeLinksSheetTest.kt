package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import io.elftrace.app.core.models.NativeLinkRow
import io.elftrace.app.core.models.NativeLinksReport
import io.elftrace.app.ui.screens.NativeLinksSheet
import io.elftrace.app.ui.screens.compactAbi
import io.elftrace.app.ui.screens.compactClassName
import io.elftrace.app.ui.screens.middleEllipsis
import io.elftrace.app.ui.theme.ELFTraceTheme
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the Native Links sheet on the JVM: a flat row per Java `native`
 * declaration, the library and tag as annotation, the address on the right,
 * and a tap that hands the row back for the Disasm jump. PNGs land in
 * `app/build/reports/screenshots/`, since this box only has renders.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class NativeLinksSheetTest {

    @get:Rule
    val compose = createComposeRule()

    private val init = NativeLinkRow(
        className = "com.example.demo.Native",
        methodName = "init",
        signature = "(Ljava/lang/String;)V",
        abi = "arm64-v8a",
        library = "libdemo.so",
        address = 0x1A2B4,
        kind = "export",
        symbol = "Java_com_example_demo_Native_init"
    )
    private val tick = NativeLinkRow(
        className = "com.example.demo.Native",
        methodName = "tick",
        signature = "(I)J",
        abi = "arm64-v8a",
        library = "libdemo.so",
        address = 0x2C3D4,
        kind = "register_natives",
        symbol = "tick(I)J"
    )
    private val missing = NativeLinkRow(
        className = "com.example.demo.Native",
        methodName = "missingOne",
        signature = "()V",
        kind = "unresolved"
    )
    private val report = NativeLinksReport(
        dexFiles = 1,
        declared = 3,
        resolved = 2,
        unresolved = 1,
        abis = listOf("arm64-v8a"),
        links = listOf(init, tick, missing)
    )

    private fun content(onOpen: (NativeLinkRow) -> Unit = {}) = render(report, false, onOpen)

    private fun render(
        report: NativeLinksReport?,
        loading: Boolean,
        onOpen: (NativeLinkRow) -> Unit = {}
    ) {
        compose.setContent {
            ELFTraceTheme(darkTheme = true) {
                Surface(Modifier.fillMaxSize()) {
                    NativeLinksSheet(
                        label = "com.example.demo",
                        report = report,
                        loading = loading,
                        error = null,
                        opening = null,
                        onRetry = {},
                        onOpen = onOpen,
                        onDismiss = {}
                    )
                }
            }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun rows_show_method_library_tag_and_address() {
        content()

        compose.onNodeWithText("init").assertIsDisplayed()
        compose.onAllNodesWithText("com.example.demo.Native").assertCountEquals(3)
        compose.onAllNodesWithText("libdemo.so").assertCountEquals(2)
        compose.onNodeWithText("RegisterNatives").assertIsDisplayed()
        compose.onNodeWithText("0x0001A2B4").assertIsDisplayed()
        compose.onNodeWithText("0x0002C3D4").assertIsDisplayed()
        compose.onNodeWithText("missingOne").assertIsDisplayed()
        compose.onNodeWithText("no implementation in this package").assertIsDisplayed()
        compose.onNodeWithText("missing").assertIsDisplayed()
        // The sheet is joined with spacing, never with middot separators.
        compose.onAllNodesWithText("·", substring = true).assertCountEquals(0)

        snapshot("native-links-sheet")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun filter_narrows_to_the_typed_method() {
        content()

        compose.onNode(hasSetTextAction()).performTextInput("tick")

        // The "tick" method row survives; the filter field itself also holds
        // that text, so identify the row by its address instead.
        compose.onNodeWithText("0x0002C3D4").assertIsDisplayed()
        compose.onAllNodesWithText("0x0001A2B4").assertCountEquals(0)
        compose.onAllNodesWithText("init").assertCountEquals(0)
        compose.onAllNodesWithText("missingOne").assertCountEquals(0)
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun implemented_row_opens_and_missing_row_does_not() {
        var opened: NativeLinkRow? = null
        content(onOpen = { opened = it })

        compose.onNodeWithText("tick").performClick()
        assertEquals(tick, opened)

        opened = null
        compose.onNodeWithText("missingOne").assertHasNoClickAction()
        assertNull(opened)
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun loading_shows_the_scanner_instead_of_rows() {
        render(report = null, loading = true)

        compose.onNodeWithText("Scanning native links").assertIsDisplayed()
        compose.onAllNodesWithText("Scanning native links...").assertCountEquals(0)
        compose.onAllNodesWithText("init").assertCountEquals(0)
        snapshot("native-links-loading")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun report_without_native_methods_says_so() {
        render(
            report = NativeLinksReport(dexFiles = 1, declared = 0, resolved = 0, unresolved = 0),
            loading = false
        )

        compose.onNodeWithText("No native methods declared in this APK.").assertIsDisplayed()
        snapshot("native-links-empty")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun long_class_path_keeps_the_class_name_and_shortens_the_abi() {
        val long = NativeLinkRow(
            className = "com/applovin/impl/sdk/NativeCrashReporter",
            methodName = "report",
            signature = "()V",
            abi = "armeabi-v7a",
            library = "libapplovin-native-crash-reporter.so",
            address = 0x3D4E5,
            kind = "export",
            symbol = "Java_com_applovin_impl_sdk_NativeCrashReporter_report"
        )
        render(
            report = NativeLinksReport(
                dexFiles = 1, declared = 1, resolved = 1, unresolved = 0,
                abis = listOf("armeabi-v7a"), links = listOf(long)
            ),
            loading = false
        )

        // The class name at the end survives; only the package in between is elided.
        compose.onNodeWithText("com/.../NativeCrashReporter").assertIsDisplayed()
        // ABI labels are compact, so the tag is never clipped to "ar".
        compose.onNodeWithText("arm32").assertIsDisplayed()
        compose.onAllNodesWithText("armeabi-v7a").assertCountEquals(0)
        snapshot("native-links-long-class")
    }

    @Test
    fun compact_helpers_keep_the_tail() {
        assertEquals("com/.../NativeCrashReporter", compactClassName("com/applovin/impl/sdk/NativeCrashReporter"))
        assertEquals("com/example/demo/Native", compactClassName("com/example/demo/Native"))
        assertEquals(
            "com/.../NativeC...geImpl",
            compactClassName("com/applovin/impl/sdk/NativeCrashReporterBridgeImpl", maxChars = 24)
        )
        // A dotted class name has no path to cut, so both of its ends are kept.
        assertEquals(
            "a.very.long.package...ativeCrashReporter",
            compactClassName("a.very.long.package.that.keeps.going.and.going.NativeCrashReporter", maxChars = 40)
        )
        assertEquals("abcdefghijkl", middleEllipsis("abcdefghijkl", 20))
        assertEquals("abcd...ijkl", middleEllipsis("abcdefghijkl", 11))
        assertEquals("arm64", compactAbi("arm64-v8a"))
        assertEquals("arm32", compactAbi("armeabi-v7a"))
        assertEquals("arm32", compactAbi("armeabi"))
        assertEquals("x86_64", compactAbi("x86_64"))
        assertEquals("x86", compactAbi("x86"))
        assertEquals("unknown-abi", compactAbi("unknown-abi"))
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
