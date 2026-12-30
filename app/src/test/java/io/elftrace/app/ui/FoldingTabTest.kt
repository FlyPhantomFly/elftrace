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
import io.elftrace.app.core.models.PlanPatch
import io.elftrace.app.ui.screens.FoldingTab
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.AnalysisEngine
import io.elftrace.app.viewmodel.BranchFolding
import io.elftrace.app.viewmodel.PlanPatcher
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
 * The fake-branch tab rendered on the JVM. PNGs land in
 * `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class FoldingTabTest {
    @get:Rule
    val compose = createComposeRule()

    private var written = 0

    private var nothing = false

    private val engine = object : AnalysisEngine {
        override fun analyze(kind: String, args: String, token: Long): String = when (kind) {
            "bcf_scan" ->
                """{"scanned":40,"foldable_count":2,"functions":[
                    {"name":"verify_pin","address":"0x4a10","branches":6},
                    {"name":"JNI_OnLoad","address":"0x1200","branches":1}]}"""
            else -> {
                val branches = if (nothing) {
                    ""
                } else {
                    """
                    {"address":"0x4a5c","instruction":"b.lt #0x4a70","taken":true,"target":"0x4a70",
                     "original":"ab000054","patched":"05000014",
                     "reads":[{"address":"0x12000","name":"x.1","value":"0x0"},
                              {"address":"0x12004","name":"y.2","value":"0x0"}]}"""
                }
                """{"function":"verify_pin","address":"0x4a10","runs_compared":10,"branches":[$branches],
                    "left":[{"address":"0x4b00","instruction":"cbz w8, #0x4b20",
                    "why":"flag (0x12008): it is written at 0x6100"}]}"""
            }
        }

        override suspend fun nop(addresses: List<Long>): List<Long> = emptyList()

        override fun newToken(kind: String) = 1L

        override fun cancel(token: Long) = Unit
    }

    private val patcher = object : PlanPatcher {
        override suspend fun apply(patches: List<PlanPatch>): Int {
            written += patches.size
            return patches.size
        }

        override suspend fun takeBack(patches: List<PlanPatch>, depth: Int) = true
    }

    private fun show(current: Long = 0) {
        val scope = CoroutineScope(Dispatchers.Unconfined)
        val folding = BranchFolding(scope, engine, patcher, Dispatchers.Unconfined)
        compose.setContent {
            ELFTraceTheme {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.padding(14.dp)) { FoldingTab(folding, current, onOpen = {}) }
                }
            }
        }
    }

    private fun shot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        File(dir, "folding-$name.png").outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `a scan lists the functions and one opens with its branches`() {
        show(current = 0x4a10)
        compose.onNodeWithText("Find fake branches").performClick()
        compose.onNodeWithText("2 functions with fake branches", substring = true).assertIsDisplayed()
        compose.onNodeWithText("0x1200 · 1 branch").assertIsDisplayed()
        shot("list")

        compose.onNodeWithText("verify_pin").performClick()
        compose.onNodeWithText("1 branch can be folded, 1 left alone", substring = true).assertIsDisplayed()
        compose.onNodeWithText("0x4a5c: b.lt #0x4a70 → always goes to 0x4a70").assertIsDisplayed()
        compose.onNodeWithText("decided by x.1 = 0x0, y.2 = 0x0").assertIsDisplayed()
        compose.onNodeWithText("0x4b00: flag (0x12008): it is written at 0x6100").assertIsDisplayed()
        shot("function")

        // Nothing is written before the question is answered.
        compose.onNodeWithText("Apply patches").performClick()
        compose.onNodeWithText("Fold these branches?").assertIsDisplayed()
        assertEquals(0, written)
        shot("confirm")
        compose.onNodeWithText("Apply").performClick()
        compose.waitForIdle()
        assertEquals(1, written)
        compose.onNodeWithText("Take back").assertIsDisplayed()
    }

    @Test
    fun `a function with nothing proven offers nothing`() {
        nothing = true
        show(current = 0x4a10)
        compose.onNodeWithText("Check this function").performClick()
        compose.onNodeWithText("No branch here is proven", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Apply patches").assertDoesNotExist()
        compose.onNodeWithText("Back to the list").performClick()
        compose.onNodeWithText("Find fake branches").assertIsDisplayed()
    }
}
