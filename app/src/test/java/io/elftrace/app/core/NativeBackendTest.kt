package io.elftrace.app.core

import android.content.Context
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf

@RunWith(RobolectricTestRunner::class)
class NativeBackendTest {
    @get:Rule
    val folder = TemporaryFolder()
    private val context: Context = RuntimeEnvironment.getApplication()

    @Test
    fun `signature libraries are unpacked once per app version`() {
        val target = File(folder.root, "signatures")
        // A library of an older version of the app.
        target.mkdirs()
        val old = File(target, "libcxx-ndk-r26-arm64.sig.json").apply { writeText("{}") }
        val unpack = { NativeBackend.unpack(context, "signatures", target, refresh = true) }

        assertEquals(target, unpack())
        assertFalse(old.exists())
        val flutter = File(target, "flutter-arm64.sigz")
        assertTrue(flutter.length() > 1_000_000)

        flutter.writeText("kept")
        unpack()
        assertEquals("the same version copies nothing", "kept", flutter.readText())

        val info = context.packageManager.getPackageInfo(context.packageName, 0)
        info.lastUpdateTime += 1
        shadowOf(context.packageManager).installPackage(info)
        unpack()
        assertTrue(flutter.length() > 1_000_000)

        flutter.delete()
        unpack()
        assertTrue("a missing file is put back", flutter.exists())
    }

    @Test
    fun `an update of the app keeps the user's plugins and says which they are`() {
        val target = File(folder.root, "plugins")
        val shelf = PluginShelf(target)
        shelf.save("mine", "{\"id\":\"mine\"}")
        val retired = File(target, "retired-built-in.json").apply { writeText("{}") }

        NativeBackend.unpack(context, "plugins", target, refresh = true)

        assertFalse(retired.exists())
        assertTrue(target.list().orEmpty().size > 10)
        assertEquals(listOf("{\"id\":\"mine\"}"), shelf.all())
        val shipped = context.assets.list("plugins").orEmpty()
        assertTrue(shipped.none { PluginShelf.owns(it) })
    }
}
