package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.ComposeContentTestRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.theme.ELFTraceTheme
import java.io.File

/** Puts [content] on the app's page, in the theme and text size to test. */
internal fun ComposeContentTestRule.show(dark: Boolean = true, fontScale: Float = 1f, content: @Composable () -> Unit) =
    setContent {
        val density = LocalDensity.current
        CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
            ELFTraceTheme(darkTheme = dark) {
                Surface { Column(Modifier.padding(8.dp)) { content() } }
            }
        }
    }

/** Writes what is on screen to `app/build/reports/screenshots/`; look at it. */
internal fun ComposeContentTestRule.shot(name: String) {
    val file = File("build/reports/screenshots/$name.png")
    file.parentFile?.mkdirs()
    file.outputStream().use {
        onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it)
    }
}
