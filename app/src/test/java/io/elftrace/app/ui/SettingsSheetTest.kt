package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.UriHandler
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.click
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.AppLinks
import io.elftrace.app.core.ReleaseInfo
import io.elftrace.app.ui.components.SettingsDialog
import io.elftrace.app.ui.components.SettingsSheet
import io.elftrace.app.ui.components.openSafeLink
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.viewmodel.UpdateCheckState
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowToast

/** The Settings sheet on the JVM: every tab, every update state and the links. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class SettingsSheetTest {
    @get:Rule
    val compose = createComposeRule()

    private val release = ReleaseInfo(
        tag = "v4.0.0",
        version = "4.0.0",
        name = "ELFTrace 4.0.0",
        htmlUrl = "https://github.com/FlyPhantomFly/elftrace/releases/tag/v4.0.0"
    )
    private val links = mutableListOf<String>()
    private var toggles = 0
    private var mcpOpened = 0
    private var licenses = 0
    private var checks = 0
    private var closed = 0

    private fun show(
        initial: UpdateCheckState = UpdateCheckState.Idle,
        dark: Boolean = true,
        fontScale: Float = 1f,
        mcpRunning: Boolean = true
    ): MutableState<UpdateCheckState> {
        val state = mutableStateOf(initial)
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme(darkTheme = dark) {
                    Surface(Modifier.fillMaxSize()) {
                        Box(Modifier.fillMaxSize().padding(12.dp), contentAlignment = Alignment.Center) {
                            Card(
                                colors = CardDefaults.cardColors(
                                    containerColor = LocalELFTraceColors.current.surface
                                ),
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
                            ) {
                                SettingsSheet(
                                    versionName = "3.6.4",
                                    versionCode = 3604,
                                    isDark = dark,
                                    mcpRunning = mcpRunning,
                                    updateState = state.value,
                                    onToggleTheme = { toggles++ },
                                    onOpenMcp = { mcpOpened++ },
                                    onOpenLicenses = { licenses++ },
                                    onCheckForUpdates = { checks++ },
                                    onOpenLink = { links += it },
                                    onClose = { closed++ }
                                )
                            }
                        }
                    }
                }
            }
        }
        return state
    }

    private fun shot(name: String) {
        val file = File("build/reports/screenshots/settings_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use {
            compose.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    @Test
    fun `general tab switches the theme from the whole row and opens MCP settings`() {
        show(dark = true, mcpRunning = true)
        compose.onNodeWithText("Settings").assertIsDisplayed()
        compose.onNodeWithText("Dark theme").assertIsDisplayed()
        compose.onNodeWithText("Running — port, token and home folder").assertIsDisplayed()
        val tabHeight = compose.onNodeWithText("General").fetchSemanticsNode().size.height
        assertTrue("tabs are 48 dp touch targets", tabHeight >= 48 * compose.density.density)
        compose.onNodeWithText("Dark theme").assertIsOn().performTouchInput {
            click(Offset(4f, centerY))
        }
        assertEquals(1, toggles)
        compose.onNodeWithText("MCP Server").performClick()
        assertEquals(1, mcpOpened)
        shot("general_dark")
    }

    @Test
    fun `general tab shows the server off in the light theme`() {
        show(dark = false, mcpRunning = false)
        compose.onNodeWithText("Dark theme").assertIsOff()
        compose.onNodeWithText("Off — port, token and home folder").assertIsDisplayed()
        shot("general_light")
    }

    @Test
    fun `updates tab checks GitHub and shows each result`() {
        val state = show(UpdateCheckState.Idle)
        compose.onNodeWithText("Updates").performClick()
        compose.onNodeWithText("3.6.4 (3604)").assertIsDisplayed()
        compose.onNodeWithText("Check for updates").performClick()
        assertEquals(1, checks)
        shot("updates_idle_dark")

        state.value = UpdateCheckState.Checking
        compose.waitForIdle()
        compose.onNodeWithText("Checking…").assertIsNotEnabled()
        compose.onNodeWithText("Checking GitHub Releases…").assertIsDisplayed()

        state.value = UpdateCheckState.UpToDate("3.6.4", "3.6.4")
        compose.waitForIdle()
        compose.onNodeWithText("ELFTrace 3.6.4 is the latest release.").assertIsDisplayed()
        shot("updates_latest_dark")

        state.value = UpdateCheckState.UpToDate("4.0.0", "3.6.4")
        compose.waitForIdle()
        compose.onNodeWithText(
            "No newer release found. GitHub's latest is 3.6.4; you have 4.0.0."
        ).assertIsDisplayed()

        state.value = UpdateCheckState.Available("3.6.4", release)
        compose.waitForIdle()
        compose.onNodeWithText("Version 4.0.0 is available — you have 3.6.4.").assertIsDisplayed()
        compose.onNodeWithText("Release 4.0.0 on GitHub").performScrollTo().performClick()
        compose.onNodeWithText("Changelog").performScrollTo().performClick()
        compose.onNodeWithText("Releases on GitHub").performScrollTo().performClick()
        assertEquals(
            listOf(
                release.htmlUrl,
                AppLinks.changelog("3.6.4"),
                AppLinks.RELEASES
            ),
            links
        )
        compose.onNodeWithText("Version 4.0.0 is available — you have 3.6.4.").performScrollTo().assertIsDisplayed()
        shot("updates_available_dark")

        state.value = UpdateCheckState.Failed("GitHub rate limit reached")
        compose.waitForIdle()
        compose.onNodeWithText("Could not check for updates: GitHub rate limit reached").assertIsDisplayed()
        compose.onNodeWithText("Try again").performClick()
        assertEquals(2, checks)
        shot("updates_failed_dark")
    }

    @Test
    fun `about tab describes the app and links to the installed release`() {
        show(dark = false)
        compose.onNodeWithText("About").performClick()
        compose.onNodeWithText("Version 3.6.4 (3604)").assertIsDisplayed()
        compose.onNodeWithText("ELFTrace analyses ELF libraries", substring = true).assertIsDisplayed()
        shot("about_light")

        compose.onNodeWithText("Documentation").performScrollTo().performClick()
        compose.onNodeWithText("Source code").performScrollTo().performClick()
        compose.onNodeWithText("Changelog").performScrollTo().performClick()
        compose.onNodeWithText("Issues").performScrollTo().performClick()
        assertEquals(
            listOf(
                AppLinks.documentation("3.6.4"),
                AppLinks.REPOSITORY,
                AppLinks.changelog("3.6.4"),
                AppLinks.ISSUES
            ),
            links
        )
        compose.onNodeWithText("Licenses").performScrollTo().performClick()
        assertEquals(1, licenses)
    }

    @Test
    fun `large text keeps every settings control reachable`() {
        show(UpdateCheckState.Available("3.6.4", release), dark = false, fontScale = 2f)
        compose.onNodeWithText("Dark theme").assertIsDisplayed()
        compose.onNodeWithText("MCP Server").assertIsDisplayed()
        shot("general_200_light")
        compose.onNodeWithText("Updates").performClick()
        compose.onNodeWithText("3.6.4 (3604)").assertIsDisplayed()
        compose.onNodeWithText("Check for updates").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Release 4.0.0 on GitHub").performScrollTo().assertIsDisplayed()
        shot("updates_200_light")
        compose.onNodeWithText("About").performClick()
        compose.onNodeWithText("Documentation").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Licenses").performScrollTo().assertIsDisplayed()
        shot("about_200_light")
        compose.onNodeWithText("Close").performClick()
        assertEquals(1, closed)
    }

    @Test
    @Config(qualifiers = "w800dp-h360dp-xhdpi")
    fun `a short landscape window scrolls the settings content`() {
        show(UpdateCheckState.Available("3.6.4", release), dark = true)
        compose.onNodeWithText("About").performClick()
        compose.onNodeWithText("Documentation").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Licenses").performScrollTo().assertIsDisplayed()
        shot("about_landscape")
    }

    @Test
    @Config(qualifiers = "w800dp-h360dp-xhdpi")
    fun `another tab opens at its own top after scrolling`() {
        show(UpdateCheckState.Available("3.6.4", release), dark = true)
        compose.onNodeWithText("Updates").performClick()
        compose.onNodeWithText("Releases on GitHub").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("About").performClick()
        compose.onNodeWithText("Bytecode & ELF").assertIsDisplayed()
    }

    @Test
    fun `safe link opener refuses non-https and reports a browser failure`() {
        val opened = mutableListOf<String>()
        var rejected = 0
        var failed = 0
        openSafeLink("intent://scan/#Intent;scheme=zxing;end", { opened += it }, { rejected++ }, { failed++ })
        openSafeLink("http://github.com/FlyPhantomFly/elftrace", { opened += it }, { rejected++ }, { failed++ })
        openSafeLink("https://github.com/FlyPhantomFly/elftrace", { opened += it }, { rejected++ }, { failed++ })
        openSafeLink(
            "https://github.com/FlyPhantomFly/elftrace",
            { throw IllegalStateException("no browser") },
            { rejected++ },
            { failed++ }
        )
        assertEquals(listOf("https://github.com/FlyPhantomFly/elftrace"), opened)
        assertEquals(2, rejected)
        assertEquals(1, failed)
    }

    @Test
    fun `the dialog refuses a release link that is not https`() {
        val opened = mutableListOf<String>()
        compose.setContent {
            CompositionLocalProvider(
                LocalUriHandler provides object : UriHandler {
                    override fun openUri(uri: String) {
                        opened += uri
                    }
                }
            ) {
                ELFTraceTheme(darkTheme = true) {
                    SettingsDialog(
                        versionName = "3.6.4",
                        versionCode = 3604,
                        isDark = true,
                        mcpRunning = false,
                        updateState = UpdateCheckState.Available(
                            "3.6.4",
                            release.copy(
                                htmlUrl = "http://github.com/FlyPhantomFly/elftrace/releases/tag/v4.0.0"
                            )
                        ),
                        onDismiss = {},
                        onToggleTheme = {},
                        onOpenMcp = {},
                        onOpenLicenses = {},
                        onCheckForUpdates = {}
                    )
                }
            }
        }
        compose.onNodeWithText("Updates").performClick()
        compose.onNodeWithText("Release 4.0.0 on GitHub").performScrollTo().performClick()
        assertTrue(opened.isEmpty())
        assertEquals("This link cannot be opened", ShadowToast.getTextOfLatestToast())
    }
}
