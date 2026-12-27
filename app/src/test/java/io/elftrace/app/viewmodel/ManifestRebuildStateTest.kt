package io.elftrace.app.viewmodel

import io.elftrace.app.core.PackageInstall.Existing
import io.elftrace.app.core.RebuiltPackage
import io.elftrace.app.core.models.ManifestDiff
import io.elftrace.app.core.models.ManifestEdits
import java.io.File
import java.io.IOException
import kotlin.coroutines.Continuation
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Manifest switches in [ApkRebuilder]: preview first, stale previews dropped, tokens cancelled. */
class ManifestRebuildStateTest {
    private class FakeEngine : RebuildEngine {
        val builtWith = mutableListOf<ManifestEdits>()
        val previewTokens = mutableListOf<Long>()
        val cancelledTokens = mutableListOf<Long>()
        var previewFailure: String? = null
        var blockToken: Long? = 1L
        var previewLines: List<String>? = null

        /** Tokens whose preview blocks in a non-cancellable native call until resumed by hand. */
        val blocked = mutableMapOf<Long, Continuation<ManifestDiff>>()
        val built = RebuiltPackage("com.example", listOf(File("a.apk")))

        override suspend fun build(
            origin: PackageOrigin, manifestEdits: ManifestEdits, progress: (String) -> Unit, check: () -> Unit
        ): RebuiltPackage {
            builtWith += manifestEdits
            progress("Signing")
            return built
        }

        override suspend fun manifestPreview(source: ApkSource, edits: ManifestEdits, token: Long): ManifestDiff {
            previewTokens += token
            previewFailure?.let { throw IOException(it) }
            if (token == blockToken) {
                return suspendCoroutine { cont -> blocked[token] = cont }
            }
            return ManifestDiff(lines = previewLines ?: listOf("android:debuggable: false -> true (token $token)"))
        }

        override fun newManifestToken(): Long = ++nextToken
        override fun cancelManifestToken(token: Long) { cancelledTokens += token }
        override fun existing(rebuilt: RebuiltPackage) = Existing.None
        override fun save(rebuilt: RebuiltPackage, label: String) = "/Download/$label.apk"
        override suspend fun install(rebuilt: RebuiltPackage): String? = null
        override fun askToUninstall(packageName: String) {}
        override fun discard() {}

        private var nextToken = 0L
    }

    private val engine = FakeEngine()
    private val scope = CoroutineScope(Dispatchers.Unconfined)
    private val rebuilder = ApkRebuilder(scope, engine, Dispatchers.Unconfined)
    private val origin = PackageOrigin(ApkSource("Example", listOf("/base.apk")), null, "")
    private val state get() = rebuilder.state.value!!

    @Test
    fun `rebuild waits until the difference is loaded, and passes the exact switches`() {
        rebuilder.show(origin)
        assertTrue("nothing to rebuild yet", !state.canRebuild)
        rebuilder.build()
        assertTrue(engine.builtWith.isEmpty())

        rebuilder.setManifestEdits(ManifestEdits(debuggable = true))
        assertTrue(state.manifestDiff.loading)
        assertFalse(state.manifestReady)
        assertTrue("Rebuild is disabled while the difference is loading", !state.manifestReady)
        rebuilder.build()
        assertTrue("must not build before difference shown", engine.builtWith.isEmpty())

        // The native call for token 1 finishes late; the difference arrives.
        engine.blocked.remove(1L)?.resume(ManifestDiff(lines = listOf("android:debuggable: (not set) -> true")))
        assertFalse(state.manifestDiff.loading)
        assertTrue(state.manifestReady)
        assertEquals(1, engine.previewTokens.size)

        rebuilder.build()
        assertEquals(listOf(ManifestEdits(debuggable = true)), engine.builtWith)
        assertEquals(engine.built, state.built)
    }

    @Test
    fun `a slow preview from an older switch choice never overwrites the newer one`() {
        rebuilder.show(origin)
        rebuilder.setManifestEdits(ManifestEdits(debuggable = true)) // token counter -> first token
        val firstToken = engine.previewTokens.single()
        assertTrue(state.manifestDiff.loading)

        // Second switch cancels the first token and starts a fast preview.
        rebuilder.setManifestEdits(ManifestEdits(debuggable = true, trustUserCerts = true))
        assertTrue(engine.cancelledTokens.contains(firstToken))
        assertFalse(state.manifestDiff.loading)
        val latestDiff = state.manifestDiff.value
        assertEquals(ManifestEdits(debuggable = true, trustUserCerts = true), state.manifestEdits)

        // Late reply for the first switch arrives now and must be ignored.
        engine.blocked.remove(firstToken)?.resume(ManifestDiff(lines = listOf("STALE")))
        assertEquals(latestDiff, state.manifestDiff.value)
        assertTrue(state.manifestDiff.value!!.lines.none { it == "STALE" })
        assertTrue(state.manifestReady)
    }

    @Test
    fun `preview errors stop a rebuild and are shown, and keep-all skips preview`() {
        rebuilder.show(origin)
        engine.previewFailure = "networkSecurityConfig resource not found"
        rebuilder.setManifestEdits(ManifestEdits(trustUserCerts = true))
        assertEquals("networkSecurityConfig resource not found", state.manifestDiff.error)
        assertFalse(state.manifestReady)
        rebuilder.build()
        assertTrue(engine.builtWith.isEmpty())

        engine.previewFailure = null
        val callsBefore = engine.previewTokens.size
        rebuilder.setManifestEdits(ManifestEdits()) // all Keep
        assertEquals(callsBefore, engine.previewTokens.size)
        assertTrue(state.manifestReady)
        assertEquals(emptyList<String>(), state.manifestDiff.value?.lines)
    }

    @Test
    fun `changing switches after a build clears the stale build`() {
        engine.blockToken = 99L // nothing blocks
        val r = ApkRebuilder(CoroutineScope(Dispatchers.Unconfined), engine, Dispatchers.Unconfined)
        r.show(origin)
        r.setManifestEdits(ManifestEdits(cleartext = true))
        assertTrue(r.state.value!!.manifestReady)
        r.build()
        assertTrue(r.state.value!!.built != null)

        r.setManifestEdits(ManifestEdits(cleartext = false))
        assertNull("a changed switch invalidates the built copy", r.state.value!!.built)
        assertFalse(r.state.value!!.installed)
    }

    @Test
    fun `closing during a blocked preview cancels its native token`() {
        val localEngine = FakeEngine()
        val r = ApkRebuilder(CoroutineScope(Dispatchers.Unconfined), localEngine, Dispatchers.Unconfined)
        r.show(origin)
        r.setManifestEdits(ManifestEdits(debuggable = true))
        assertTrue(localEngine.blocked.containsKey(1L))
        r.close()
        assertTrue(localEngine.cancelledTokens.contains(1L))
        assertNull(r.state.value)
        // Late native return after close changes nothing (state stays null).
        localEngine.blocked.remove(1L)?.resume(ManifestDiff(lines = listOf("late")))
        assertNull(r.state.value)
    }

    @Test
    fun `manifest-only switches with an empty difference cannot trigger a failing rebuild`() {
        engine.blockToken = 99L // fast preview path
        engine.previewLines = emptyList()
        val r = ApkRebuilder(CoroutineScope(Dispatchers.Unconfined), engine, Dispatchers.Unconfined)
        r.show(origin)
        r.setManifestEdits(ManifestEdits(debuggable = true))
        assertTrue("difference loaded cleanly", r.state.value!!.manifestReady)
        assertFalse("nothing changes, so Rebuild must be disabled", r.state.value!!.canRebuild)
        r.build()
        assertTrue("engine.build must not run for an empty difference", engine.builtWith.isEmpty())

        val withLib = r.state.value!!.copy(
            origin = origin.copy(member = "lib/arm64-v8a/liba.so")
        )
        assertTrue(withLib.canRebuild)
    }
}
