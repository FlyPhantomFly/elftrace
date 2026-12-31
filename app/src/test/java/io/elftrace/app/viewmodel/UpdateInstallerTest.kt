package io.elftrace.app.viewmodel

import io.elftrace.app.core.ReleaseAsset
import io.elftrace.app.core.ReleaseInfo
import java.io.File
import java.net.HttpURLConnection
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Download, proof and install of a new version, with the device replaced. */
class UpdateInstallerTest {
    @get:Rule val temp = TemporaryFolder()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @After
    fun stop() = scope.cancel()

    private val apkBytes = ByteArray(4_096) { (it % 251).toByte() }
    private val apkHash = MessageDigest.getInstance("SHA-256").digest(apkBytes).joinToString("") { "%02x".format(it) }

    private val release = ReleaseInfo(
        tag = "v4.1.0",
        version = "4.1.0",
        name = "ELFTrace 4.1.0",
        htmlUrl = "https://github.com/FlyPhantomFly/elftrace/releases/tag/v4.1.0",
        apk = ReleaseAsset("ELFTrace_4.1.0.apk", "https://example.invalid/a.apk", apkBytes.size.toLong()),
        checksums = ReleaseAsset("SHA256SUMS", "https://example.invalid/SHA256SUMS", 100)
    )

    private inner class FakeSteps(
        var sums: String = "$apkHash  ELFTrace_4.1.0.apk\n",
        var served: ByteArray = apkBytes,
        var verdict: String? = null,
        var allowed: Boolean = true,
        var installAnswer: String? = null,
        var unanswered: Int = 0,
        val holdDownload: CountDownLatch? = null
    ) : UpdateSteps {
        var downloads = 0
        var installs = mutableListOf<File>()
        var askedToAllow = 0
        val started = CountDownLatch(1)

        override val directory: File = File(temp.root, "updates")

        override fun checksums(release: ReleaseInfo, onConnection: (HttpURLConnection) -> Unit) = sums

        override fun download(
            release: ReleaseInfo,
            target: File,
            onProgress: (Long, Long) -> Unit,
            onConnection: (HttpURLConnection) -> Unit
        ): String {
            downloads++
            target.parentFile?.mkdirs()
            target.writeBytes(served.copyOf(served.size / 2))
            onProgress(served.size / 2L, served.size.toLong())
            started.countDown()
            holdDownload?.let { hold ->
                // Stands in for a slow socket; a cancel shows up through onConnection's check.
                while (!hold.await(10, TimeUnit.MILLISECONDS)) {
                    onConnection(DummyConnection)
                }
            }
            target.writeBytes(served)
            onProgress(served.size.toLong(), served.size.toLong())
            return MessageDigest.getInstance("SHA-256").digest(served).joinToString("") { "%02x".format(it) }
        }

        override fun verify(apk: File, release: ReleaseInfo) = verdict

        override fun mayInstall() = allowed

        override fun askToAllowInstalls() {
            askedToAllow++
        }

        override suspend fun install(apk: File): String? {
            installs += apk
            // A question Android lost: no answer ever comes.
            if (unanswered-- > 0) awaitCancellation()
            return installAnswer
        }
    }

    private object DummyConnection : HttpURLConnection(java.net.URL("https://example.invalid")) {
        override fun disconnect() {}
        override fun usingProxy() = false
        override fun connect() {}
    }

    /** The state a run ends in; [UpdateInstaller.start] marks it busy before it returns. */
    private fun UpdateInstaller.await(): UpdateInstallState = runBlocking {
        withTimeout(10_000) {
            while (busy) kotlinx.coroutines.delay(5)
        }
        state.value
    }

    @Test
    fun `a proven download goes to Android's installer`() {
        val steps = FakeSteps()
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertEquals(UpdateInstallState.Installed("4.1.0"), installer.await())
        val installed = steps.installs.single()
        assertEquals(File(steps.directory, "ELFTrace_4.1.0.apk"), installed)
        assertTrue(installed.readBytes().contentEquals(apkBytes))
    }

    @Test
    fun `a download that does not match SHA256SUMS is deleted, not installed`() {
        val steps = FakeSteps(served = ByteArray(4_096) { 9 })
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertEquals(
            UpdateInstallState.Failed("4.1.0", "The download does not match SHA256SUMS"),
            installer.await()
        )
        assertTrue(steps.installs.isEmpty())
        assertFalse(File(steps.directory, "ELFTrace_4.1.0.apk").exists())
    }

    @Test
    fun `a release without the APK in SHA256SUMS is not downloaded`() {
        val steps = FakeSteps(sums = "$apkHash  something-else.apk")
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertEquals(
            UpdateInstallState.Failed("4.1.0", "SHA256SUMS does not list ELFTrace_4.1.0.apk"),
            installer.await()
        )
        assertEquals(0, steps.downloads)
    }

    @Test
    fun `a signer or package that does not fit stops before Android`() {
        val steps = FakeSteps(verdict = "The download is not ELFTrace")
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertEquals(UpdateInstallState.Failed("4.1.0", "The download is not ELFTrace"), installer.await())
        assertTrue(steps.installs.isEmpty())
        assertFalse(File(steps.directory, "ELFTrace_4.1.0.apk").exists())
    }

    @Test
    fun `without the install permission the proven file waits for the next tap`() {
        val steps = FakeSteps(allowed = false)
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertEquals(UpdateInstallState.NeedsPermission("4.1.0"), installer.await())
        installer.allowInstalls()
        assertEquals(1, steps.askedToAllow)

        steps.allowed = true
        installer.start(release)
        assertEquals(UpdateInstallState.Installed("4.1.0"), installer.await())
        assertEquals("the proven APK is not downloaded twice", 1, steps.downloads)
    }

    @Test
    fun `a declined install can be tried again without downloading`() {
        val steps = FakeSteps(installAnswer = "The installation was canceled")
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertEquals(UpdateInstallState.Failed("4.1.0", "The installation was canceled"), installer.await())
        steps.installAnswer = null
        installer.start(release)
        assertEquals(UpdateInstallState.Installed("4.1.0"), installer.await())
        assertEquals(1, steps.downloads)
        assertEquals(2, steps.installs.size)
    }

    @Test
    fun `cancel stops the download and removes the partial file`() {
        val hold = CountDownLatch(1)
        val steps = FakeSteps(holdDownload = hold)
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertTrue(steps.started.await(5, TimeUnit.SECONDS))
        assertTrue(installer.state.value is UpdateInstallState.Downloading)
        installer.start(release) // ignored while one runs
        installer.cancel()
        runBlocking {
            withTimeout(5_000) { installer.state.first { it == UpdateInstallState.Idle } }
            while (installer.busy) kotlinx.coroutines.delay(10)
        }
        hold.countDown()
        assertEquals(1, steps.downloads)
        assertTrue(steps.installs.isEmpty())
        assertFalse(File(steps.directory, "ELFTrace_4.1.0.apk").exists())
    }

    private fun UpdateInstaller.waitFor(found: (UpdateInstallState) -> Boolean) = runBlocking {
        withTimeout(10_000) { state.first(found) }
    }

    @Test
    fun `a question that never comes back can be asked again without downloading`() {
        val steps = FakeSteps(unanswered = 1)
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        installer.waitFor { it is UpdateInstallState.Installing }
        installer.askAgain(release)
        assertEquals(UpdateInstallState.Installed("4.1.0"), installer.await())
        assertEquals(1, steps.downloads)
        assertEquals(2, steps.installs.size)
    }

    @Test
    fun `waiting for Android's answer can be canceled and keeps the download`() {
        val steps = FakeSteps(unanswered = 1)
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        installer.waitFor { it is UpdateInstallState.Installing }
        installer.cancel()
        assertEquals(UpdateInstallState.Idle, installer.await())
        assertTrue(File(steps.directory, "ELFTrace_4.1.0.apk").isFile)
    }

    @Test
    fun `Android is asked only once the app is on screen`() {
        val steps = FakeSteps()
        val onScreen = CompletableDeferred<Unit>()
        val installer = UpdateInstaller(scope, steps) { onScreen.await() }
        installer.start(release)
        installer.waitFor { it is UpdateInstallState.Verifying }
        Thread.sleep(200)
        assertTrue(steps.installs.isEmpty())
        onScreen.complete(Unit)
        assertEquals(UpdateInstallState.Installed("4.1.0"), installer.await())
    }

    @Test
    fun `the permission given in Android's settings shows on return`() {
        val steps = FakeSteps(allowed = false)
        val installer = UpdateInstaller(scope, steps)
        installer.start(release)
        assertEquals(UpdateInstallState.NeedsPermission("4.1.0"), installer.await())
        steps.allowed = true
        installer.refreshPermission()
        assertEquals(UpdateInstallState.NeedsPermission("4.1.0", allowed = true), installer.state.value)
    }
}
