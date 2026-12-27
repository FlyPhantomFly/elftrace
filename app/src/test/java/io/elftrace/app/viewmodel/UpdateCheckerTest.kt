package io.elftrace.app.viewmodel

import io.elftrace.app.core.ReleaseInfo
import io.elftrace.app.core.UpdateCheckException
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The manual check: one run at a time, released on failure and cancellation. */
class UpdateCheckerTest {
    private val release = ReleaseInfo(
        tag = "v4.0.0",
        version = "4.0.0",
        name = "ELFTrace 4.0.0",
        htmlUrl = "https://github.com/FlyPhantomFly/elftrace/releases/tag/v4.0.0"
    )

    @Test
    fun `a newer release is offered`() = runBlocking {
        val checker = UpdateChecker("3.6.4") { _, _ -> release }
        assertEquals(UpdateCheckState.Idle, checker.state.value)
        checker.checkForUpdate()
        assertEquals(UpdateCheckState.Available("3.6.4", release), checker.state.value)
    }

    @Test
    fun `the same or older version is up to date`() = runBlocking {
        val checker = UpdateChecker("3.6.4") { _, _ ->
            release.copy(version = "3.6.4", tag = "v3.6.4")
        }
        checker.checkForUpdate()
        assertEquals(UpdateCheckState.UpToDate("3.6.4", "3.6.4"), checker.state.value)

        val newer = UpdateChecker("4.0.0") { _, _ ->
            release.copy(version = "3.6.4", tag = "v3.6.4")
        }
        newer.checkForUpdate()
        assertEquals(UpdateCheckState.UpToDate("4.0.0", "3.6.4"), newer.state.value)
    }

    @Test
    fun `a check failure keeps the message for the dialog`() = runBlocking {
        val checker = UpdateChecker("3.6.4") { _, _ ->
            throw UpdateCheckException("GitHub rate limit reached")
        }
        checker.checkForUpdate()
        assertEquals(UpdateCheckState.Failed("GitHub rate limit reached"), checker.state.value)
    }

    @Test
    fun `an unexpected failure still says something useful`() = runBlocking {
        val checker = UpdateChecker("3.6.4") { _, _ -> throw IllegalStateException("boom") }
        checker.checkForUpdate()
        assertEquals(UpdateCheckState.Failed("Could not check for updates"), checker.state.value)
    }

    @Test
    fun `a second tap while checking does not start another request`() = runBlocking {
        val started = CountDownLatch(1)
        val gate = CountDownLatch(1)
        val calls = AtomicInteger()
        val checker = UpdateChecker("3.6.4") { _, _ ->
            calls.incrementAndGet()
            started.countDown()
            assertTrue("the check released", gate.await(5, TimeUnit.SECONDS))
            release
        }
        val job = launch(Dispatchers.Default) { checker.checkForUpdate() }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS))
            withTimeout(5_000) { checker.state.first { it == UpdateCheckState.Checking } }
            checker.checkForUpdate()
            assertEquals(1, calls.get())
            assertEquals(UpdateCheckState.Checking, checker.state.value)
        } finally {
            gate.countDown()
            job.join()
        }
        assertEquals(UpdateCheckState.Available("3.6.4", release), checker.state.value)
    }

    @Test
    fun `simultaneous taps start only one request`() = runBlocking {
        val started = CountDownLatch(1)
        val gate = CountDownLatch(1)
        val calls = AtomicInteger()
        val ready = CountDownLatch(8)
        val returned = CountDownLatch(7)
        val checker = UpdateChecker("3.6.4") { _, _ ->
            calls.incrementAndGet()
            started.countDown()
            assertTrue("the check released", gate.await(5, TimeUnit.SECONDS))
            release
        }
        // IO, not Default: the latch blocks the thread, and Default has only one
        // worker per CPU, so fewer than 8 CPUs would starve the other callers.
        val jobs = List(8) {
            launch(Dispatchers.IO) {
                ready.countDown()
                assertTrue("all callers ready", ready.await(5, TimeUnit.SECONDS))
                checker.checkForUpdate()
                returned.countDown()
            }
        }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS))
            assertTrue("other callers returned", returned.await(5, TimeUnit.SECONDS))
            assertEquals(1, calls.get())
        } finally {
            gate.countDown()
            jobs.forEach { it.join() }
        }
        assertEquals(1, calls.get())
        assertEquals(UpdateCheckState.Available("3.6.4", release), checker.state.value)
    }

    @Test
    fun `cancelling a blocked check disconnects the request and returns to idle`() = runBlocking {
        val started = CountDownLatch(1)
        val disconnected = CountDownLatch(1)
        val checker = UpdateChecker("3.6.4") { _, onConnection ->
            val connection = object : HttpURLConnection(URL("https://example.invalid/")) {
                override fun disconnect() {
                    disconnected.countDown()
                }

                override fun usingProxy(): Boolean = false

                override fun connect() = Unit
            }
            onConnection(connection)
            started.countDown()
            if (!disconnected.await(5, TimeUnit.SECONDS)) {
                throw AssertionError("cancelling did not disconnect the request")
            }
            throw IOException("socket closed")
        }
        val job = launch(Dispatchers.Default) { checker.checkForUpdate() }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS))
            withTimeout(5_000) { checker.state.first { it == UpdateCheckState.Checking } }
            job.cancel()
            withTimeout(2_000) { job.join() }
            assertTrue(disconnected.await(1, TimeUnit.SECONDS))
            assertEquals(UpdateCheckState.Idle, checker.state.value)
        } finally {
            job.cancel()
            job.join()
        }
    }
}
