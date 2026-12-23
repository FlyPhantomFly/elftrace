package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.LoadedPlugin
import io.elftrace.app.core.models.PluginFinding
import io.elftrace.app.core.models.PluginManifest
import io.elftrace.app.core.models.PluginPatch
import io.elftrace.app.core.models.PluginReport
import io.elftrace.app.core.models.PluginRule
import io.elftrace.app.ui.screens.PluginCard
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LightThemeColors
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The plugin card's chips and its Patch All button share one row: the button
 * sits right-aligned, 30 dp tall, instead of dropping onto its own line.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PluginCardRowTest {

    @get:Rule
    val compose = createComposeRule()

    private fun plugin() = LoadedPlugin(
        manifest = PluginManifest(
            id = "test.plugin",
            name = "Key length check",
            description = "Flags RSA key lengths below 2048 bits.",
            rules = listOf(PluginRule(), PluginRule(), PluginRule())
        ),
        rawJson = "{}",
        lastReport = PluginReport(
            plugin_id = "test.plugin",
            plugin_name = "Key length check",
            total_findings = 1,
            findings = listOf(
                PluginFinding(
                    rule_name = "short-rsa",
                    rule_type = "const",
                    address = 0x1a2c4,
                    patch = PluginPatch(mode = "bytes", value = "00", offset = 0x1a2c4)
                )
            )
        )
    )

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun patchAllSharesTheChipRow() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(12.dp)) {
                        PluginCard(
                            plugin = plugin(),
                            isExpanded = true,
                            onToggleExpand = {},
                            onRemove = {},
                            onJumpToAddress = { _, _, _ -> },
                            onApplyPatch = {},
                            onPatchAll = {}
                        )
                    }
                }
            }
        }
        compose.waitForIdle()

        val rules = compose.onNodeWithText("3 RULES", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        val patchAll = compose.onNodeWithText("Patch All", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        assertEquals("Patch All sits on the chips row", rules.top, patchAll.top, 4f)
        assertTrue("Patch All is right of the chips", patchAll.left > rules.right)

        val dir = File("build/reports/screenshots").apply { mkdirs() }
        compose.onRoot().captureToImage().asAndroidBitmap().let {
            File(dir, "plugin-card-360.png").outputStream()
                .use { out -> it.compress(Bitmap.CompressFormat.PNG, 100, out) }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun patchAllKeepsItsRowInLightMode() {
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                Surface(color = LightThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(12.dp)) {
                        PluginCard(
                            plugin = plugin(),
                            isExpanded = false,
                            onToggleExpand = {},
                            onRemove = {},
                            onJumpToAddress = { _, _, _ -> },
                            onApplyPatch = {},
                            onPatchAll = {}
                        )
                    }
                }
            }
        }
        compose.waitForIdle()
        val rules = compose.onNodeWithText("3 RULES", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        val patchAll = compose.onNodeWithText("Patch All", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        println("rules=$rules patchAll=$patchAll")
        assertEquals("Patch All sits on the chips row", rules.top, patchAll.top, 4f)
        assertTrue("Patch All is right of the chips", patchAll.left > rules.right)
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun findingRowShowsOneRightAlignedPatchButton() {
        val findings = listOf(
            PluginFinding(
                rule_name = "void-return",
                address = 0x2a1b0,
                patch = PluginPatch(mode = "ret", value = "ret_void", offset = 0x2a1b0)
            ),
            PluginFinding(
                rule_name = "nop-call",
                address = 0x2a1c4,
                patch = PluginPatch(mode = "bytes", value = "nop", offset = 0x2a1c4)
            ),
            PluginFinding(
                rule_name = "false-return",
                address = 0x2a1d8,
                patch = PluginPatch(mode = "ret", value = "ret_false", offset = 0x2a1d8)
            )
        )
        val plugin = LoadedPlugin(
            manifest = PluginManifest(id = "test.patches", name = "Patches", rules = listOf(PluginRule())),
            rawJson = "{}",
            lastReport = PluginReport(
                plugin_id = "test.patches",
                plugin_name = "Patches",
                total_findings = findings.size,
                findings = findings
            )
        )
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(12.dp)) {
                        PluginCard(
                            plugin = plugin,
                            isExpanded = true,
                            onToggleExpand = {},
                            onRemove = {},
                            onJumpToAddress = { _, _, _ -> },
                            onApplyPatch = {},
                            onPatchAll = {}
                        )
                    }
                }
            }
        }
        compose.waitForIdle()

        compose.onAllNodesWithText("Inspect", useUnmergedTree = true).assertCountEquals(0)
        compose.onNodeWithText("VOID", useUnmergedTree = true).assertExists()
        compose.onNodeWithText("NOP", useUnmergedTree = true).assertExists()
        compose.onNodeWithText("FALSE", useUnmergedTree = true).assertExists()

        val severityEdge = compose.onAllNodesWithText("INFO", useUnmergedTree = true)[0]
            .fetchSemanticsNode().boundsInRoot.right
        val buttons = compose.onAllNodesWithText("Patch")
        buttons.assertCountEquals(3)
        val buttonNode = buttons[0].fetchSemanticsNode()
        val button = buttonNode.boundsInRoot
        val chip = compose.onNodeWithText("VOID", useUnmergedTree = true)
            .fetchSemanticsNode().boundsInRoot
        val px = with(compose.density) { 1.dp.toPx() }
        assertEquals("Patch button keeps the compact 32 dp height", 32f * px, button.height, 2f)
        assertTrue(
            "Patch button keeps a 44 dp touch target, got ${buttonNode.touchBoundsInRoot.height / px} dp",
            buttonNode.touchBoundsInRoot.height >= 44f * px
        )
        assertTrue("Patch kind tag is on the left of the button", chip.right < button.left)
        // The severity label already sits on the finding's right edge, so the
        // patch button must end there too rather than after a leading label.
        assertEquals(
            "Patch button is right-aligned with the finding's right edge",
            severityEdge,
            button.right,
            2f
        )
    }
}
