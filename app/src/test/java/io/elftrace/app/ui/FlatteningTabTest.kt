package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.CffNode
import io.elftrace.app.core.models.CffPatch
import io.elftrace.app.ui.screens.FlatteningTab
import io.elftrace.app.ui.screens.cffStep
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.AnalysisEngine
import io.elftrace.app.viewmodel.Flattening
import io.elftrace.app.viewmodel.FlatteningPatcher
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The flattening tab rendered on the JVM. PNGs land in
 * `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class FlatteningTabTest {
    @get:Rule
    val compose = createComposeRule()

    private var written = 0

    private var refused: String? = null

    private val engine = object : AnalysisEngine {
        override fun analyze(kind: String, args: String, token: Long): String = when (kind) {
            "cff_scan" ->
                """{"scanned":1280,"flattened_count":2,"functions":[
                    {"name":"verify_pin","address":"0x4a10","cases":16},
                    {"name":"sub_00007bf0","address":"0x7bf0","cases":7}]}"""
            else -> {
                val outcome = refused?.let { """"refused":"$it"""" }
                    ?: """"plan":{"patches":[{"address":"0x4a58","original":"00","patched":"01"}],
                        "left":[{"case":"0x4a80","at":"0x4a9c","why":"where it goes depends on data"}],
                        "paths_compared":32,"runs_compared":8}"""
                """{"recovery":{"function":"verify_pin","address":"0x4a10",
                    "entry":{"address":"0x4a10","kind":"one","next":["0x4a80"]},
                    "cases":[{"address":"0x4a80","kind":"two","condition":"eq","next":["0x4ac0","0x4b00"]},
                    {"address":"0x4ac0","kind":"one","next":["return"]}]},$outcome}"""
            }
        }

        override suspend fun nop(addresses: List<Long>): List<Long> = emptyList()

        override fun newToken(kind: String) = 1L

        override fun cancel(token: Long) = Unit
    }

    private val patcher = object : FlatteningPatcher {
        override suspend fun apply(patches: List<CffPatch>): Int {
            written += patches.size
            return patches.size
        }

        override suspend fun takeBack(patches: List<CffPatch>, depth: Int) = true
    }

    private fun show(current: Long = 0): Flattening {
        val scope = CoroutineScope(Dispatchers.Unconfined)
        val flattening = Flattening(scope, engine, patcher, Dispatchers.Unconfined)
        compose.setContent {
            ELFTraceTheme {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.padding(14.dp)) { FlatteningTab(flattening, current, onOpen = {}) }
                }
            }
        }
        return flattening
    }

    private fun shot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        File(dir, "flattening-$name.png").outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `a scan lists the functions and one opens with its steps and a plan`() {
        show(current = 0x4a10)
        compose.onNodeWithText("Check this function").assertIsDisplayed()
        compose.onNodeWithText("Find flattened functions").performClick()
        compose.onNodeWithText("2 flattened functions", substring = true).assertIsDisplayed()
        shot("list")

        compose.onNodeWithText("verify_pin").performClick()
        compose.onNodeWithText("1 jump can be made direct, 1 left alone", substring = true).assertIsDisplayed()
        compose.onNodeWithText("0x4a80 → 0x4ac0 if equal, else 0x4b00").assertIsDisplayed()
        compose.onNodeWithText("0x4a9c: where it goes depends on data").assertIsDisplayed()
        shot("function")

        // Nothing is written before the question is answered.
        compose.onNodeWithText("Apply patches").performClick()
        compose.onNodeWithText("Make the jumps direct?").assertIsDisplayed()
        assertEquals(0, written)
        shot("confirm")
        compose.onNodeWithText("Apply").performClick()
        compose.waitForIdle()
        assertEquals(1, written)
        compose.onNodeWithText("Take back").assertIsDisplayed()
        shot("applied")
    }

    @Test
    fun `a function that cannot be patched says why and offers nothing`() {
        refused = "the dispatcher compares a value that comes from data"
        show(current = 0x4a10)
        compose.onNodeWithText("Check this function").performClick()
        compose.onNodeWithText("No patch: the dispatcher", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Apply patches").assertDoesNotExist()
        compose.onNodeWithText("Back to the list").performClick()
        compose.onNodeWithText("Find flattened functions").assertIsDisplayed()
    }

    @Test
    fun `steps read as lines`() {
        assertEquals("0x10 → 0x20", cffStep(CffNode("0x10", "one", listOf("0x20"))))
        val two = CffNode("0x10", "two", listOf("0x20", "0x30"), condition = "l")
        assertEquals("0x10 → 0x20 if less, else 0x30", cffStep(two))
        assertEquals("0x10 → one of 0x20, return", cffStep(CffNode("0x10", "several", listOf("0x20", "return"))))
        assertEquals("0x10 → not known: why", cffStep(CffNode("0x10", "unresolved", why = "why")))
    }
}
