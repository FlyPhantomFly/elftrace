package io.elftrace.app.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import io.elftrace.app.core.InstalledApp
import io.elftrace.app.core.PackageInstall.Existing
import io.elftrace.app.core.RebuiltPackage
import io.elftrace.app.core.installedApps
import io.elftrace.app.core.installedPaths
import io.elftrace.app.ui.components.MoreInputs
import io.elftrace.app.ui.screens.InstalledAppsCard
import io.elftrace.app.ui.screens.RebuildCard
import io.elftrace.app.viewmodel.ApkSource
import io.elftrace.app.viewmodel.EmulationForm
import io.elftrace.app.viewmodel.JavaArgument
import io.elftrace.app.viewmodel.PackageOrigin
import io.elftrace.app.viewmodel.RebuildState
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class RebuildAndAppsTest {
    @get:Rule val compose = createComposeRule()

    private val pressed = mutableListOf<String>()
    private val before = RebuildState(
        PackageOrigin(ApkSource("Example Wallet", listOf("/base.apk")), "/base.apk", "lib/arm64-v8a/libpay.so")
    )
    private val done = before.copy(built = RebuiltPackage("com.example", listOf(File("a"), File("b"))))

    private fun sheet(state: RebuildState, dark: Boolean = true, scale: Float = 1f) = compose.show(dark, scale) {
        RebuildCard(
            state, { pressed += "build" }, { pressed += "install" }, { pressed += "uninstall" }, { pressed += "save" }, { pressed += "close" }
        )
    }

    @Test
    fun `it says what changes before it starts`() {
        sheet(before)
        compose.shot("rebuild_before_dark")
        compose.onNodeWithText("new signature", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Rebuild").performClick()
        assertEquals(listOf("build"), pressed)
    }

    @Test
    fun `work can be cancelled`() {
        sheet(before.copy(working = "Signing 2 of 3"))
        compose.onNodeWithText("Rebuild").assertIsNotEnabled()
        compose.onNodeWithText("Cancel").performClick()
        assertEquals(listOf("close"), pressed)
    }

    @Test
    fun `an original in the way is named with what removing it costs`() {
        sheet(done.copy(existing = Existing.Other), dark = false, scale = 1.5f)
        compose.shot("rebuild_conflict_light_150")
        compose.onNodeWithText("deletes its data", substring = true).assertExists()
        compose.onNodeWithText("Install").assertDoesNotExist()
        compose.onNodeWithText("Uninstall Original").performClick()
        assertEquals(listOf("uninstall"), pressed)
    }

    @Test
    fun `a ready app is installed or saved`() {
        sheet(done.copy(savedTo = "Download/com.example_rebuilt.apks"))
        compose.onNodeWithText("Install").performClick()
        compose.onNodeWithText("Save to Downloads").performClick()
        assertEquals(listOf("install", "save"), pressed)
    }

    @Test
    fun `apps are searched and system apps are one tap away`() {
        val apps = listOf(
            InstalledApp("Wallet", "com.example.wallet", listOf("/a")),
            InstalledApp("Notes", "org.example.notes", listOf("/b")),
            InstalledApp("Settings Storage", "com.example.storage", listOf("/c"), system = true)
        )
        compose.show(true, 1f) { InstalledAppsCard(apps, { pressed += it.pkg }, {}) }
        compose.shot("installed_apps_dark")
        compose.onNodeWithText("Settings Storage").assertDoesNotExist()
        compose.onNode(hasSetTextAction()).performTextInput("com.EXAMPLE")
        compose.onNodeWithText("Notes").assertDoesNotExist()
        compose.onNodeWithText("System 1").performClick()
        compose.onNodeWithText("Settings Storage").performClick()
        assertEquals(listOf("com.example.storage"), pressed)
    }

    @Test
    fun `apps without a launcher icon are listed, this one is not`() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        fun add(name: String, flag: Int, split: String? = null) = shadowOf(context.packageManager).installPackage(
            PackageInfo().apply {
                packageName = name
                applicationInfo = ApplicationInfo().apply {
                    packageName = name
                    flags = flag
                    sourceDir = "/data/app/$name/base.apk"
                    splitSourceDirs = split?.let { arrayOf(it) }
                }
            }
        )
        add("com.example.keyboard", 0, "/data/app/split.apk")
        add("com.example.core", ApplicationInfo.FLAG_SYSTEM)
        val apps = installedApps(context.packageManager, context.packageName).associateBy { it.pkg }
        assertEquals(listOf("/data/app/com.example.keyboard/base.apk", "/data/app/split.apk"), apps["com.example.keyboard"]?.apkPaths)
        assertEquals(true, apps["com.example.core"]?.system)
        assertEquals(listOf("/data/app/com.example.core/base.apk"), installedPaths(context.packageManager, "com.example.core"))
        assertEquals(null, installedPaths(context.packageManager, "com.example.gone"))
        assertEquals(null, apps[context.packageName])
    }

    @Test
    fun `the other inputs unfold and take Java values`() {
        var form by mutableStateOf(EmulationForm(buffer = "41 42", java = listOf(JavaArgument("2", "secret"))))
        var open by mutableStateOf(false)
        compose.show(true, 1f) {
            Column(Modifier.verticalScroll(rememberScrollState())) { MoreInputs(form, open, { open = it }) { form = it } }
        }
        compose.onNodeWithText("Call first").assertDoesNotExist()
        compose.onNodeWithText("More Inputs   2 set").performClick()
        compose.onNodeWithText("Add Java Object").performClick()
        compose.shot("emulation_inputs_dark")
        assertEquals(2, form.java.size)
        assertEquals(true, form.java.last().isObject)
    }
}
