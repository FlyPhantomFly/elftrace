package io.elftrace.app.viewmodel

import io.elftrace.app.core.PackageInstall.Existing
import io.elftrace.app.core.RebuiltPackage
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkRebuilderTest {
    private val asked = mutableListOf<String>()
    private var there = Existing.Other
    private var hold: CompletableDeferred<Unit>? = null
    private var failure: String? = null
    private val built = RebuiltPackage("com.example", listOf(File("base.apk")))
    private val origin = PackageOrigin(ApkSource("Example", listOf("/base.apk")), "/base.apk", "lib/arm64-v8a/liba.so")
    private val rebuilder = ApkRebuilder(
        CoroutineScope(Dispatchers.Unconfined),
        object : RebuildEngine {
            override suspend fun build(origin: PackageOrigin, progress: (String) -> Unit, check: () -> Unit): RebuiltPackage {
                asked += "build"
                progress("Signing")
                hold?.await()
                failure?.let { throw IOException(it) }
                return built
            }
            override fun existing(rebuilt: RebuiltPackage) = there
            override fun save(rebuilt: RebuiltPackage, label: String) = "Download/$label.apk"
            override suspend fun install(rebuilt: RebuiltPackage) = failure
            override fun askToUninstall(packageName: String) { asked += "uninstall $packageName" }
            override fun discard() { asked += "discard" }
        },
        Dispatchers.Unconfined
    )
    private val state get() = rebuilder.state.value!!

    @Test
    fun `build, uninstall the original, install`() {
        rebuilder.show(origin)
        assertTrue("nothing happens before the user says so", asked.isEmpty())
        rebuilder.build()
        assertEquals(built to Existing.Other, state.built to state.existing)
        rebuilder.uninstall()
        there = Existing.None
        rebuilder.lookAgain()
        assertEquals(Existing.None, state.existing)
        rebuilder.save()
        assertEquals("Download/Example.apk", state.savedTo)
        there = Existing.Ours
        rebuilder.install()
        assertTrue(state.installed)
        assertEquals(listOf("build", "uninstall com.example"), asked)
    }

    @Test
    fun `failures are shown and can be tried again`() {
        failure = "Not enough free space"
        rebuilder.show(origin)
        rebuilder.build()
        assertEquals("Not enough free space", state.error)
        assertNull(state.working)
        failure = null
        rebuilder.build()
        assertNull(state.error)
        failure = "The installation was cancelled"
        rebuilder.install()
        assertFalse(state.installed)
        assertEquals(failure, state.error)
    }

    @Test
    fun `closing stops the work, then removes its files`() {
        hold = CompletableDeferred()
        rebuilder.show(origin)
        rebuilder.build()
        rebuilder.build()
        assertEquals("Signing", state.working)
        rebuilder.close()
        assertNull(rebuilder.state.value)
        assertEquals(listOf("build", "discard"), asked)
        rebuilder.show(origin)
        assertNull(state.built)
    }
}
