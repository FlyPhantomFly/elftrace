package io.elftrace.app.core

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import androidx.test.core.app.ApplicationProvider
import io.elftrace.app.AppActivity
import io.elftrace.app.LauncherActivity
import java.io.File
import kotlin.math.hypot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
class AppLogoTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    private fun launcherEntries() = context.packageManager.queryIntentActivities(
        Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(context.packageName), 0
    ).map { it.activityInfo.name }

    @Test
    fun `the launcher always has exactly one entry, the chosen logo's`() {
        assertEquals(listOf("io.elftrace.app.MainActivity"), launcherEntries())
        for (logo in AppLogo.entries + AppLogo.EPhantom) {
            AppLogo.choose(context, logo)
            assertEquals(listOf("io.elftrace.app" + logo.entry), launcherEntries())
            assertEquals(logo, AppLogo.chosen(context))
        }
    }

    @Test
    fun `a logo chosen in 4_4_0 is still the one on the launcher`() {
        val saved = context.getSharedPreferences("appearance", Context.MODE_PRIVATE)
        for ((name, logo, entry) in listOf(
            Triple("EGhost", AppLogo.EPhantom, ".MainActivity"),
            Triple("HexGhost", AppLogo.HexPhantom, ".LogoHexGhost"),
            Triple("TraceGhost", AppLogo.TracePhantom, ".LogoTraceGhost")
        )) {
            saved.edit().putString("logo", name).commit()
            assertEquals(logo, AppLogo.chosen(context))
            AppLogo.apply(context)
            assertEquals(listOf("io.elftrace.app$entry"), launcherEntries())
        }
    }

    @Test
    fun `a start from the launcher hands over to the app's own activity`() {
        val entry = Intent(Intent.ACTION_MAIN).setClassName(context, "io.elftrace.app.MainActivity")
        val started = Robolectric.buildActivity(LauncherActivity::class.java, entry).create().get()
        assertTrue(started.isFinishing)
        val next = shadowOf(started).nextStartedActivity
        assertEquals(AppActivity::class.java.name, next.component?.className)
        assertEquals(Intent.ACTION_MAIN, next.action)
        // In a task of its own: the entry's task goes when another logo is chosen.
        assertTrue(next.flags and Intent.FLAG_ACTIVITY_NEW_TASK != 0)
        val launcher = context.packageManager.getActivityInfo(ComponentName(context, LauncherActivity::class.java), 0)
        assertNotEquals(context.packageName, launcher.taskAffinity)
    }

    private fun picture(name: String, side: Int = 216) = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888).also {
        val id = context.resources.getIdentifier(name, "drawable", context.packageName)
        val drawable = requireNotNull(context.getDrawable(id)) { name }
        drawable.setBounds(0, 0, side, side)
        drawable.draw(Canvas(it))
    }

    @Test
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    @Config(sdk = [34])
    fun `every logo fits a round icon and keeps its face in one colour`() {
        val logos = AppLogo.entries - AppLogo.Classic
        val sheet = Bitmap.createBitmap(216 * logos.size, 432, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(sheet).apply { drawColor(Color.DKGRAY) }
        logos.forEachIndexed { index, logo ->
            val name = context.resources.getResourceEntryName(logo.foreground)
            canvas.drawBitmap(picture(context.resources.getResourceEntryName(logo.background)), 216f * index, 0f, null)
            for ((row, file) in listOf(name, name + "_mono").withIndex()) {
                val drawn = picture(file)
                canvas.drawBitmap(drawn, 216f * index, 216f * row, null)
                val inked = (0 until 216 * 216).filter { Color.alpha(drawn.getPixel(it % 216, it / 216)) > 128 }
                assertTrue("$file is empty", inked.size > 2000)
                // The launcher's circle: 36 of 108 around the middle.
                assertTrue("$file is cut off", inked.all { hypot(it % 216 - 107.5, it / 216 - 107.5) <= 72.5 })
            }
            val mono = picture(name + "_mono")
            // Android sees only the outline, so without holes the face would be gone.
            val face = (80..115).sumOf { y -> (90..126).count { x -> Color.alpha(mono.getPixel(x, y)) < 128 } }
            assertTrue("$name has no face in one colour", face > 60)
        }
        val file = File("build/reports/screenshots/logos.png").apply { parentFile?.mkdirs() }
        file.outputStream().use { sheet.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
