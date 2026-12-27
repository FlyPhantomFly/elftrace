package io.elftrace.app.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import io.elftrace.app.core.PackageInstall.Existing
import io.elftrace.app.core.models.ManifestDiff
import io.elftrace.app.core.models.ManifestEdits
import io.elftrace.app.ui.screens.RebuildCard
import io.elftrace.app.viewmodel.ApkSource
import io.elftrace.app.viewmodel.Loadable
import io.elftrace.app.viewmodel.PackageOrigin
import io.elftrace.app.viewmodel.RebuildState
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
class RebuildManifestSheetTest {
    @get:Rule val compose = createComposeRule()

    private val origin = PackageOrigin(ApkSource("Example Wallet", listOf("/base.apk")), null, "")
    private val seen = mutableListOf<ManifestEdits>()
    private var builds = 0

    private fun render(
        state: RebuildState,
        dark: Boolean = true,
        fontScale: Float = 1f
    ) = compose.show(dark = dark, fontScale = fontScale) {
        RebuildCard(
            state = state,
            onBuild = { builds++ },
            onInstall = {},
            onUninstall = {},
            onSave = {},
            onClose = {},
            onManifestEdits = { seen += it }
        )
    }

    @Test
    fun `four switches are offered and tapping them reports exact edits`() {
        render(RebuildState(origin))
        compose.onNodeWithText("Manifest switches").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Debuggable").assertIsDisplayed()
        compose.onNodeWithText("Cleartext traffic").assertIsDisplayed()
        compose.onNodeWithText("Exported components").assertIsDisplayed()
        compose.onNodeWithText("Trust user certificates").assertIsDisplayed()

        // Rebuild is disabled when nothing would change (no code edits, all Keep).
        compose.onNodeWithText("Rebuild").assertIsNotEnabled()

        compose.onAllNodesWithText("On")[0].performScrollTo().performClick() // Debuggable On
        compose.onAllNodesWithText("On")[1].performScrollTo().performClick() // Cleartext On
        compose.onNodeWithText("Export all").performScrollTo().performClick()
        compose.onAllNodesWithText("On")[2].performScrollTo().performClick() // Trust user certs On

        assertEquals(ManifestEdits(debuggable = true), seen[0])
        assertEquals(ManifestEdits(cleartext = true), seen[1])
        assertEquals(ManifestEdits(exported = true), seen[2])
        assertEquals(ManifestEdits(trustUserCerts = true), seen[3])
        compose.onNodeWithText("Unexport all").performScrollTo().performClick()
        assertEquals(ManifestEdits(exported = false), seen.last())
    }

    @Test
    fun `difference is shown before rebuild and gates the rebuild button`() {
        val edits = ManifestEdits(debuggable = true)
        var state by mutableStateOf(RebuildState(origin, manifestEdits = edits, manifestDiff = Loadable(loading = true)))
        compose.show {
            RebuildCard(
                state = state,
                onBuild = { builds++ },
                onInstall = {},
                onUninstall = {},
                onSave = {},
                onClose = {},
                onManifestEdits = { seen += it }
            )
        }
        compose.onNodeWithText("Rebuild").assertIsNotEnabled()
        compose.onNodeWithText("Rebuild").performClick()
        assertEquals(0, builds)

        // Loaded difference: line and note visible, Rebuild enabled.
        state = RebuildState(
            origin,
            manifestEdits = edits,
            manifestDiff = Loadable(
                ManifestDiff(
                    lines = listOf("android:debuggable: (not set) -> true"),
                    notes = listOf("Users can attach a debugger.")
                )
            )
        )
        compose.waitForIdle()
        compose.onNodeWithText("Users can attach a debugger.").performScrollTo()
        compose.shot("rebuild_manifest_diff_dark")
        compose.onNodeWithText("android:debuggable: (not set) -> true").assertIsDisplayed()
        compose.onNodeWithText("Users can attach a debugger.").assertIsDisplayed()
        compose.onNodeWithText("Rebuild").assertIsEnabled().performClick()
        assertEquals(1, builds)

        // Loading with a previous value present must hide stale lines.
        state = RebuildState(
            origin,
            manifestEdits = edits,
            manifestDiff = Loadable(value = ManifestDiff(lines = listOf("STALE LINE")), loading = true)
        )
        compose.waitForIdle()
        compose.onNodeWithText("STALE LINE").assertDoesNotExist()
        compose.onNodeWithText("Checking difference...").assertIsDisplayed()
        compose.onNodeWithText("Rebuild").assertIsNotEnabled()

        // Empty difference ("already has these settings") with no code edits: Rebuild disabled.
        state = RebuildState(origin, manifestEdits = edits, manifestDiff = Loadable(ManifestDiff(lines = emptyList())))
        compose.waitForIdle()
        compose.onNodeWithText("No differences: the app already has these settings.").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Rebuild").assertIsNotEnabled()

        // Error: message shown and Rebuild disabled.
        state = RebuildState(origin, manifestEdits = edits, manifestDiff = Loadable(error = "Cannot edit networkSecurityConfig"))
        compose.waitForIdle()
        compose.onNodeWithText("Cannot edit networkSecurityConfig").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Rebuild").assertIsNotEnabled()
    }

    @Test
    fun `switches stay visible alongside a finished build`() {
        val state = RebuildState(
            origin,
            manifestEdits = ManifestEdits(trustUserCerts = true),
            manifestDiff = Loadable(ManifestDiff(lines = listOf("Added NSC"))),
            built = io.elftrace.app.core.RebuiltPackage("com.example", listOf(java.io.File("a.apk"))),
            existing = Existing.None
        )
        render(state)
        compose.onNodeWithText("Export all").performScrollTo().assertIsDisplayed()
        compose.shot("rebuild_manifest_switches_dark")
        compose.onNodeWithText("Install").assertIsDisplayed()
    }

    @Test
    fun `light theme at 200 percent font scale keeps switches usable`() {
        render(
            RebuildState(
                origin,
                manifestEdits = ManifestEdits(exported = true),
                manifestDiff = Loadable(ManifestDiff(lines = listOf("android:exported = true on 3 components")))
            ),
            dark = false,
            fontScale = 2f
        )
        compose.onNodeWithText("Export all").performScrollTo().assertIsDisplayed()
        compose.shot("rebuild_manifest_light_200")
    }

    @Test
    @Config(qualifiers = "w320dp-h640dp-xhdpi")
    fun `narrow small phone renders switches without clipping buttons`() {
        render(RebuildState(origin))
        compose.onNodeWithText("Trust user certificates").performScrollTo().assertIsDisplayed()
        compose.shot("rebuild_manifest_narrow_dark")
    }

    @Test
    @Config(qualifiers = "w840dp-h500dp-xhdpi")
    fun `short landscape window keeps difference and footer reachable`() {
        render(
            RebuildState(
                origin,
                manifestEdits = ManifestEdits(cleartext = true),
                manifestDiff = Loadable(ManifestDiff(lines = listOf("android:usesCleartextTraffic: false -> true")))
            )
        )
        compose.onNodeWithText("android:usesCleartextTraffic: false -> true").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Rebuild").assertIsEnabled()
        compose.shot("rebuild_manifest_landscape_dark")
    }
}
