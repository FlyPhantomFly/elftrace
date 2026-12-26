package io.elftrace.app.ui

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import io.elftrace.app.core.models.CrashFrame
import io.elftrace.app.core.models.CrashLibrary
import io.elftrace.app.core.models.CrashReport
import io.elftrace.app.core.models.CrashStack
import io.elftrace.app.core.models.PathDecisionPoint
import io.elftrace.app.core.models.PathToOffsetReport
import io.elftrace.app.ui.screens.CrashActions
import io.elftrace.app.ui.screens.CrashReportSheet
import io.elftrace.app.viewmodel.CrashReaderState
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class CrashReportSheetTest {
    @get:Rule val compose = createComposeRule()

    private val pressed = mutableListOf<String>()
    private val check = CrashFrame(
        0, "0x6f0", "/data/app/~~Q1==/com.example-2/lib/arm64/libguard.so",
        build_id = "aceeea", match = "build_id", function = "check_signature", function_address = "0x6d4", offset = 0x1c
    )
    private val report = CrashReport(
        library = CrashLibrary("libguard.so", "aceeea"),
        process = "com.example.app",
        signal = "signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0",
        frames = 4,
        matched = 2,
        different_build = true,
        stacks = listOf(
            CrashStack(
                listOf(
                    check,
                    check.copy(index = 1, pc = "0x650", function = "Java_com_example_Guard_init", function_address = "0x640", offset = 0x10),
                    CrashFrame(2, "0x5a1c4", "/apex/com.android.runtime/lib64/bionic/libc.so", symbol = "__libc_init+108")
                )
            ),
            CrashStack(listOf(CrashFrame(0, "0xc1a2c", "/apex/com.android.runtime/lib64/bionic/libc.so", symbol = "syscall+28")))
        )
    )
    private val actions = CrashActions(
        edit = { pressed += "edit $it" },
        read = { pressed += "read" },
        openFile = { pressed += "file" },
        again = { pressed += "again" },
        code = { pressed += "code ${it.pc}" },
        path = { pressed += "path ${it.pc}" },
        closePath = { pressed += "back" },
        open = { pressed += "open %X".format(it) },
        hide = { pressed += "hide" }
    )

    private fun sheet(state: CrashReaderState, dark: Boolean = true, scale: Float = 1f) =
        compose.show(dark, scale) { CrashReportSheet(state, actions) }

    @Test
    fun `the frames of the library lead to their code and path`() {
        sheet(CrashReaderState(visible = true, report = report))
        compose.shot("crash_report_dark")
        compose.onNodeWithText("2 of 4 frames are in libguard.so.").assertIsDisplayed()
        compose.onNodeWithText("check_signature + 0x1c").assertIsDisplayed()
        compose.onNodeWithText("__libc_init+108").assertIsDisplayed()
        // A thread that never enters the library is left out.
        compose.onAllNodesWithText("syscall+28").assertCountEquals(0)
        compose.onAllNodesWithText("Code")[0].performClick()
        compose.onAllNodesWithText("Path")[1].performClick()
        assertEquals(listOf("code 0x6f0", "path 0x650"), pressed)
    }

    @Test
    fun `a report is pasted or opened from a file`() {
        sheet(CrashReaderState(visible = true))
        compose.onNodeWithText("Read").assertIsNotEnabled()
        compose.onNodeWithText("Open File").performClick()
        assertEquals(listOf("file"), pressed)
    }

    @Test
    fun `the path lists the branches to the crash`() {
        val path = PathToOffsetReport(
            0x6f0, 0x6d4, "check_signature", 0x6e8, 0x1c,
            listOf(PathDecisionPoint(0x6e0, "cmp w0, #0; b.ne #0x6e8", "TRUE", 0x6e8))
        )
        sheet(CrashReaderState(visible = true, report = report, pathFrame = check, path = path), dark = false, scale = 1.3f)
        compose.shot("crash_path_light")
        compose.onNodeWithText("cmp w0, #0; b.ne #0x6e8").performClick()
        compose.onNodeWithText("Back").performClick()
        assertEquals(listOf("open 6E0", "back"), pressed)
    }
}
