package io.elftrace.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import io.elftrace.app.core.AppLogo
import io.elftrace.app.core.Message
import io.elftrace.app.core.MessageAction
import io.elftrace.app.core.db.KIND_HERMES
import io.elftrace.app.core.db.SessionNotes
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.ui.components.AppearanceActions
import io.elftrace.app.ui.components.AppearanceDialog
import io.elftrace.app.ui.components.AppearanceUi
import io.elftrace.app.ui.components.HistoryButtons
import io.elftrace.app.ui.components.JobsMark
import io.elftrace.app.ui.components.JobsSheet
import io.elftrace.app.ui.components.MessageBar
import io.elftrace.app.ui.screens.Export
import io.elftrace.app.ui.screens.ExportSheet
import io.elftrace.app.ui.screens.Resumable
import io.elftrace.app.ui.screens.StartActions
import io.elftrace.app.ui.screens.StartPane
import io.elftrace.app.ui.screens.SuggestionChips
import io.elftrace.app.ui.screens.ToolStatus
import io.elftrace.app.ui.screens.ToolsPane
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.ThemeMode
import io.elftrace.app.viewmodel.OpenKind
import io.elftrace.app.viewmodel.Place
import io.elftrace.app.viewmodel.RecentFile
import io.elftrace.app.viewmodel.RunningJob
import io.elftrace.app.viewmodel.Screen
import io.elftrace.app.viewmodel.Suggestion
import io.elftrace.app.viewmodel.SuggestionTarget
import io.elftrace.app.viewmodel.Tool
import io.elftrace.app.viewmodel.toolsFor
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w360dp-h800dp-xhdpi")
class NewScreensTest {
    @get:Rule
    val compose = createComposeRule()

    private val now = 1_800_000_000_000L

    private fun recent(name: String, minutes: Int, kind: String = "elf", renames: Int = 0) = RecentFile(
        SessionNotes(SessionRecord(name, "/x/$name", name, now - minutes * 60_000L, kind = kind), renames, 0, 0),
        hasCopy = true,
        open = false
    )

    private val recents = listOf(
        recent("libexample.so", 5, renames = 12),
        recent("index.android.bundle", 200, KIND_HERMES)
    )

    private fun start(mode: ThemeMode, resume: Resumable?, actions: StartActions = StartActions(), scene: Boolean = true) =
        compose.setContent {
            ELFTraceTheme(mode = mode) {
                androidx.compose.material3.Surface(color = LocalELFTraceColors.current.bg) {
                    StartPane("4.3.0", recents, resume, greet = true, actions = actions, scene = scene, now = now)
                }
            }
        }

    @Test
    fun `the start screen offers every way in and what was read last`() {
        val done = mutableListOf<String>()
        start(
            ThemeMode.Phantom, Resumable("libexample.so", "check_license"),
            StartActions(
                apps = { done += "apps" }, file = { done += "file" }, server = { done += "server" },
                settings = { done += "settings" }, help = { done += "help" }, resume = { done += "resume" },
                open = { done += it.title }, manage = { done += "manage" }, greeted = { done += "greeted" }
            )
        )
        compose.waitForIdle()
        compose.shot("start-phantom")
        listOf("An installed app", "A file", "MCP Server", "Go on where you were", "libexample.so", "Manage").forEach {
            compose.onNodeWithText(it).performScrollTo().performClick()
        }
        compose.onNodeWithContentDescription("Settings").performScrollTo().performClick()
        compose.onNodeWithContentDescription("Help").performScrollTo().performClick()
        assertEquals(
            listOf("greeted", "apps", "file", "server", "resume", "libexample.so", "manage", "settings", "help"), done
        )
    }

    @Test
    fun `the start screen in light`() {
        start(ThemeMode.Light, null)
        compose.waitForIdle()
        compose.shot("start-light")
    }

    @Test
    fun `the start screen in dark`() {
        start(ThemeMode.Dark, null)
        compose.waitForIdle()
        compose.shot("start-dark")
    }

    @Test
    @Config(qualifiers = "w800dp-h360dp-land-xhdpi")
    fun `the start screen on its side`() {
        start(ThemeMode.Dark, Resumable("libexample.so", ""), scene = false)
        compose.onNodeWithText("An installed app").assertIsDisplayed()
        compose.shot("start-landscape")
    }

    @Test
    fun `every tool has a card that opens it`() {
        val opened = mutableListOf<Tool>()
        val statuses = mapOf(
            Tool.Security to ToolStatus("35/100, 4 findings"),
            Tool.CallGraph to ToolStatus(running = true)
        )
        compose.show { ToolsPane(toolsFor(OpenKind.Elf, hasPackage = true), statuses) { opened += it } }
        compose.onNodeWithText("35/100, 4 findings").assertIsDisplayed()
        compose.onNodeWithText("Security radar").performClick()
        assertEquals(listOf(Tool.Security), opened)
        compose.shot("tools")
    }

    @Test
    fun `the tools in light at twice the text size`() {
        compose.show(dark = false, fontScale = 2f) {
            ToolsPane(toolsFor(OpenKind.Elf, hasPackage = true), emptyMap()) {}
        }
        compose.shot("tools-light-200")
    }

    @Test
    fun `every kind of export is offered`() {
        val chosen = mutableListOf<Export>()
        compose.show { ExportSheet({ chosen += it }, {}) }
        compose.shot("export")
        Export.entries.forEach { compose.onNodeWithText(it.title).performScrollTo().performClick() }
        assertEquals(Export.entries, chosen)
    }

    @Test
    fun `a job shows after a moment and can be stopped`() {
        var stopped = 0
        val jobs = listOf(
            RunningJob("Exporting code", "120 of 480  parse_header", 0.25f, lasting = true, cancel = { stopped++ })
        )
        compose.mainClock.autoAdvance = false
        compose.show {
            Column {
                JobsMark(jobs)
                JobsSheet(jobs) {}
            }
        }
        compose.onNodeWithText("25%").assertDoesNotExist()
        compose.mainClock.advanceTimeBy(1000)
        compose.onNodeWithText("25%").assertExists()
        compose.onNodeWithText("Cancel").performClick()
        compose.mainClock.advanceTimeBy(100)
        assertEquals(1, stopped)
        compose.shot("jobs")
    }

    @Test
    fun `a message offers its undo and goes when asked`() {
        val did = mutableListOf<String>()
        val message = Message(1, "Patched 4 bytes at 0x1234", false, action = MessageAction("Undo") { did += "undo" })
        compose.show { MessageBar(message) { did += "gone" } }
        compose.shot("message")
        compose.onNodeWithText("Undo").performClick()
        assertEquals(listOf("gone", "undo"), did)
        compose.onNodeWithContentDescription("Dismiss").performClick()
        assertEquals(listOf("gone", "undo", "gone"), did)
    }

    @Test
    fun `a long press on back lists the places`() {
        val opened = mutableListOf<Place>()
        val place = Place(Screen.Code, address = 0x1234, name = "check_license")
        compose.show { HistoryButtons(true, true, { listOf(place) }, {}, {}, { opened += it }) }
        compose.onNodeWithContentDescription("Forward to the next function").assertIsDisplayed()
        compose.onNodeWithContentDescription("Back to previous function").performTouchInput { longClick() }
        compose.onNodeWithText("check_license").performClick()
        assertEquals(listOf(place), opened)
    }

    @Test
    fun `suggestions open and can be hidden`() {
        val did = mutableListOf<Any>()
        val suggestion = Suggestion("2 native methods called from Java", SuggestionTarget.Filter("jni"))
        compose.show { SuggestionChips(listOf(suggestion), { did += "hidden" }) { did += it } }
        compose.onNodeWithText(suggestion.text).performClick()
        compose.onNodeWithContentDescription("Hide suggestions").performClick()
        assertEquals(listOf(suggestion, "hidden"), did)
    }

    @Test
    fun `the logos and the Phantom theme can be chosen`() {
        val did = mutableListOf<Any>()
        compose.show {
            AppearanceDialog(
                AppearanceUi(logo = AppLogo.EPhantom),
                AppearanceActions(onLogo = { did += it }, onMode = { did += it }),
                onDismiss = {}
            )
        }
        compose.shot("appearance-logos")
        compose.onNodeWithText("Trace Phantom").performScrollTo().performClick()
        assertEquals(listOf<Any>(AppLogo.TracePhantom), did)
    }

    @Test
    fun `two views share the screen`() {
        compose.show {
            TwoViewsSample()
        }
        compose.onNodeWithText("one").assertIsDisplayed()
        compose.onNodeWithText("two").assertIsDisplayed()
    }

    @androidx.compose.runtime.Composable
    private fun TwoViewsSample() = Column(Modifier.fillMaxSize()) {
        io.elftrace.app.TwoViews({ Text("one") }, { Text("two") })
    }
}
