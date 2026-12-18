package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.PackageXref
import io.elftrace.app.core.models.PackageXrefHit
import io.elftrace.app.ui.screens.CodeXrefCard
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import java.io.File
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the Package screen's cross-reference card on the JVM.
 *
 * This box has no KVM, so the Android emulator cannot boot; Robolectric with
 * native graphics is the only way to look at the real pixels. The PNGs land in
 * `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w390dp-h844dp-xhdpi")
class CodeXrefCardSnapshotTest {

    @get:Rule
    val compose = createComposeRule()

    private val report = PackageXref(
        target = "getDeviceId",
        kind = "method",
        mode = "callers",
        dex_files = 13,
        methods_indexed = 17515,
        matched = 1,
        matched_keys = listOf("Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;"),
        total = 5,
        returned = 4,
        truncated = true,
        hits = listOf(
            PackageXrefHit("com.example.app.MainActivity", "onCreate", "(Landroid/os/Bundle;)V", 2),
            PackageXrefHit("com.example.app.analytics.Tracker", "collect", "()V", 1),
            PackageXrefHit("com.example.lib.DeviceInfo", "load", "()V", 1),
            PackageXrefHit(
                "com.example.app.internal.telemetry.upload.BatchedUploadScheduler",
                "scheduleNextWindowWithBackoff",
                "(Landroid/content/Context;JJ)Landroid/app/AlarmManager\$AlarmClockInfo;",
                3
            )
        )
    )

    @Test
    fun card_phone() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        CodeXrefCard(report = report, loading = false, error = null, onQuery = { _, _, _, _ -> })
                    }
                }
            }
        }
        snapshot("xref-phone")
    }

    @Test
    fun card_loading() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        CodeXrefCard(report = null, loading = true, error = null, onQuery = { _, _, _, _ -> })
                    }
                }
            }
        }
        snapshot("xref-loading")
    }

    @Test
    fun card_error() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        CodeXrefCard(report = null, loading = false, error = "package has no DEX", onQuery = { _, _, _, _ -> })
                    }
                }
            }
        }
        snapshot("xref-error")
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
