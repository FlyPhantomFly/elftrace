package io.elftrace.app.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import io.elftrace.app.core.models.PackageComponent
import io.elftrace.app.core.models.PackageIntentFilter
import io.elftrace.app.core.models.PackageResource
import io.elftrace.app.ui.screens.PackageActions
import io.elftrace.app.ui.screens.PackageScreen
import io.elftrace.app.ui.screens.filterComponents
import io.elftrace.app.viewmodel.Loadable
import io.elftrace.app.viewmodel.PackagePlace
import io.elftrace.app.viewmodel.PackageTab
import io.elftrace.app.viewmodel.PackageUiState
import io.elftrace.app.viewmodel.PagedRows
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The Components and Resources tabs of the package screen. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class PackageDeclaredTest {
    @get:Rule val compose = createComposeRule()

    private val pressed = mutableListOf<Any?>()
    private val actions = PackageActions(
        openClass = { pressed += it },
        selectTab = { pressed += it },
        chooseResourceType = { pressed += it }
    )
    private val components = listOf(
        PackageComponent(
            "activity", "com.example.wallet.PayActivity", exported = true, deepLinks = listOf("wallet://pay"),
            intentFilters = listOf(PackageIntentFilter(listOf("android.intent.action.VIEW"), listOf("android.intent.category.BROWSABLE"), listOf("wallet://pay"))),
            concerns = listOf("reachable from a link: wallet://pay")
        ),
        PackageComponent("activity-alias", "com.example.wallet.Old", exported = true, permission = "com.example.PAY", launcher = true),
        PackageComponent("service", "com.example.wallet.SyncService", process = ":sync"),
        PackageComponent("provider", "com.example.wallet.Files", authorities = listOf("com.example.files"))
    )
    private val base = PackageUiState(label = "Example Wallet", open = true)

    private fun at(tab: PackageTab, state: PackageUiState, dark: Boolean = true, scale: Float = 1f) =
        compose.show(dark, scale) { PackageScreen(state.copy(history = listOf(PackagePlace.Root(tab))), null, actions) }

    @Test
    fun `components are filtered by kind, reach, link and authority`() {
        fun names(text: String, kind: String? = null) =
            filterComponents(components, text, kind).map { it.name.substringAfterLast('.') }
        assertEquals(listOf("PayActivity", "Old"), names("", "activity"))
        assertEquals(listOf("PayActivity", "Old"), names("", "Reachable"))
        assertEquals(listOf("PayActivity"), names(" WALLET://"))
        assertEquals(listOf("Files"), names("example.files"))
        assertEquals(emptyList<String>(), names("sync", "provider"))
    }

    @Test
    fun `a component opens to who can reach it and to its class`() {
        at(PackageTab.Components, base.copy(components = Loadable(components)))
        compose.onNodeWithText("PayActivity").performClick()
        compose.shot("package_components_dark")
        compose.onNodeWithText("Reachable from a link: wallet://pay").assertIsDisplayed()
        compose.onNodeWithText("Open the class").performClick()
        compose.onNodeWithText("Old").performClick()
        compose.onNodeWithText("Open the class").assertDoesNotExist()
        compose.onNodeWithText("Provider 1").performScrollTo().performClick()
        compose.onNodeWithText("SyncService").assertDoesNotExist()
        compose.onNodeWithText("Files").assertIsDisplayed()
        assertEquals(listOf<Any?>("Lcom/example/wallet/PayActivity;"), pressed)
    }

    @Test
    fun `resources show their values, and a type narrows them`() {
        val rows = listOf(
            PackageResource("0x7f020000", "string", "api_host", "https://api.example.invalid"),
            PackageResource("0x7f030000", "style", "Theme.Wallet", "colorPrimary = @color/teal\nwindowActionBar = false"),
            PackageResource("0x7f040000", null, null, "#ff102030")
        )
        val state = base.copy(
            resources = PagedRows(rows, more = true), resourceTypes = mapOf("string" to 412, "style" to 9, "color" to 60)
        )
        at(PackageTab.Resources, state, dark = false, scale = 1.3f)
        compose.waitForIdle()
        compose.shot("package_resources_light_130")
        compose.onNodeWithText("Resources").assertIsDisplayed()
        compose.onNodeWithText("string/api_host").assertIsDisplayed()
        compose.onNodeWithText("(no name)").assertIsDisplayed()
        compose.onNodeWithText("style 9").performClick()
        compose.onNodeWithText("Components").performScrollTo().performClick()
        assertEquals(listOf<Any?>("style", PackageTab.Components), pressed)
    }
}
