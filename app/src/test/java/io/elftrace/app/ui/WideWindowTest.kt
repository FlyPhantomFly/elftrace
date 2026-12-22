package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.dp
import io.elftrace.app.AppShell
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.viewmodel.KeyCommand
import io.elftrace.app.viewmodel.KeyCommands
import io.elftrace.app.viewmodel.Screen
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The shell on a tablet and an unfolded phone, and picking rows in a list. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w1280dp-h800dp-mdpi")
class WideWindowTest {
    @get:Rule
    val compose = createComposeRule()
    private var screen by mutableStateOf<Screen>(Screen.Files)
    private var window by mutableStateOf(windowLayout(1280, 800))
    private var fileOpen by mutableStateOf(true)
    private val names = listOf("JNI_OnLoad", "decrypt", "check_root", "sub_4F10", "main")

    private fun shell() = compose.setContent {
        ELFTraceTheme(darkTheme = true) {
            AppShell(
                window, screen, codeBeside = window.isWide && fileOpen, onNavigate = { screen = it }, hidePlugins = false,
                list = { shown ->
                    var taps by rememberSaveable { mutableIntStateOf(0) }
                    Column(Modifier.padding(12.dp)) {
                        names.forEachIndexed { i, name ->
                            FlatRow(onClick = { taps++ }, selected = i == 1) { Text(name) }
                        }
                        Text("${shown::class.simpleName} taps $taps")
                    }
                },
                code = {
                    var tab by rememberSaveable { mutableIntStateOf(0) }
                    FlatRow(onClick = { tab++ }) { Text("code $tab") }
                }
            )
        }
    }

    private fun shot(name: String) {
        val file = File("build/reports/screenshots/wide_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `the code stays beside the list, whichever list it is`() {
        shell()
        shot("tablet")
        compose.onNodeWithText("code 0").performClick()
        compose.onNodeWithText("decrypt").performClick()
        compose.onNodeWithText("Analysis").performClick()
        compose.onNodeWithText("Analysis taps 0").assertIsDisplayed()
        compose.onNodeWithText("code 1").assertIsDisplayed()
        compose.onNodeWithText("Code").performClick()
        compose.onNodeWithText("decrypt").assertDoesNotExist()
        compose.onNodeWithText("code 1").assertIsDisplayed()
        compose.onNodeWithText("Files").performClick()
        compose.onNodeWithText("Files taps 1").assertIsDisplayed()
    }

    @Test
    fun `folding keeps what each side was showing`() {
        shell()
        compose.onNodeWithText("code 0").performClick()
        compose.onNodeWithText("decrypt").performClick()
        window = windowLayout(380, 800)
        compose.onNodeWithText("Files taps 1").assertIsDisplayed()
        compose.onNodeWithText("code 1").assertDoesNotExist()
        compose.onNodeWithText("Code").performClick()
        compose.onNodeWithText("code 1").assertIsDisplayed()
    }

    @Test
    fun `without a file the list has the width`() {
        fileOpen = false
        shell()
        compose.onNodeWithText("code 0").assertDoesNotExist()
        compose.onNodeWithText("decrypt").assertIsDisplayed()
    }

    @Test
    fun `sizes that get a rail and two panes`() {
        val phone = windowLayout(393, 851)
        val rotated = windowLayout(915, 412)
        val unfolded = windowLayout(690, 829)
        val tablet = windowLayout(1280, 800)
        assertEquals(listOf(false, false, true, true), listOf(phone, rotated, unfolded, tablet).map { it.hasRail })
        assertEquals(listOf(false, false, false, true), listOf(phone, rotated, unfolded, tablet).map { it.isWide })
        assertEquals(340, windowLayout(840, 700).listPaneWidthDp)
        assertEquals(440, tablet.listPaneWidthDp)
    }

    @Test
    fun `rows are picked by long press, click and Shift`() {
        val picked = RowSelection<Int>()
        var opened = -1
        var copied = 0
        val commands = KeyCommands()
        val rows = names.indices.toList()
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                Column(Modifier.width(360.dp)) {
                    OnKeyCommand(commands, KeyCommand.Copy, enabled = picked.active) { copied = picked.keys.size }
                    SelectionBar(picked) {
                        SelectionAction("Bookmark") {}
                        SelectionAction("Copy") {}
                    }
                    rows.forEach { i ->
                        FlatRow(
                            onClick = { picked.click(i, shift = false, ctrl = false, order = { rows }) { opened = i } },
                            onLongClick = { picked.toggle(i) },
                            selected = i in picked
                        ) { Text(names[i]) }
                    }
                }
            }
        }
        compose.onNodeWithText("main").performClick()
        assertEquals(4, opened)
        compose.onNodeWithText("decrypt").performTouchInput { longClick() }
        compose.onNodeWithText("main").performClick()
        assertEquals(setOf(1, 4), picked.keys)
        shot("selection")
        compose.onNodeWithText("2 selected").assertIsDisplayed()
        commands.send(KeyCommand.Copy)
        compose.waitForIdle()
        assertEquals(2, copied)
        compose.runOnIdle { picked.click(2, shift = true, ctrl = false, order = { rows }) {} }
        assertEquals(setOf(1, 2, 3, 4), picked.keys)
        picked.keep(setOf(1, 2))
        assertEquals(setOf(1, 2), picked.keys)
        compose.onNodeWithContentDescription("End selection").performClick()
        assertFalse(picked.active)
        compose.runOnIdle { picked.click(3, shift = false, ctrl = true, order = { rows }) {} }
        assertTrue(3 in picked)
        assertEquals(4, opened)
    }
}
