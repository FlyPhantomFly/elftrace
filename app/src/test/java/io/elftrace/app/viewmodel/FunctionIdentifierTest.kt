package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.IdentifyMatch
import io.elftrace.app.core.models.IdentifyReport
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The library function sheet's state against an engine that records what it is asked. */
class FunctionIdentifierTest {
    private val matches = listOf(
        IdentifyMatch(0x10, "SSL_new", "SSL_new", "body", "openssl-arm64"),
        IdentifyMatch(0x20, "_Znwm", "operator new(unsigned long)", "body", "libcxx-ndk-arm64"),
        IdentifyMatch(0x30, "SSL_free", "SSL_free", "calls", "openssl-arm64")
    )

    @Volatile private var report = IdentifyReport(considered = 9, matches = matches)

    @Volatile private var hold: CountDownLatch? = null

    @Volatile private var accept = true
    private val asked = java.util.Collections.synchronizedList(mutableListOf<String?>())
    private val named = java.util.Collections.synchronizedList(mutableListOf<Long>())
    private val cancelled = java.util.Collections.synchronizedSet(mutableSetOf<Long>())

    private val engine = object : IdentifyEngine {
        private var tokens = 0L
        override fun search(token: Long, picked: PickedSignatures?): IdentifyReport {
            asked += picked?.name
            hold?.let { latch ->
                while (!latch.await(5, TimeUnit.MILLISECONDS)) {
                    if (token in cancelled) return IdentifyReport(error = "cancelled by the client")
                }
            }
            return report
        }

        override suspend fun name(matches: List<IdentifyMatch>): Boolean {
            named += matches.map { it.address }
            return accept
        }

        override fun newToken() = ++tokens
        override fun cancel(token: Long) { cancelled += token }
    }
    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val native = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val identifier = FunctionIdentifier(scope, engine, native)
    private val state get() = identifier.state.value

    @After
    fun close() {
        hold?.countDown()
        scope.cancel()
        main.close()
        native.close()
    }

    private fun until(what: String, done: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!done()) {
            assertTrue("no $what: $state", System.nanoTime() < end)
            Thread.sleep(2)
        }
    }

    @Test
    fun `it searches when it opens and names only what is chosen`() {
        identifier.show()
        until("result") { state.phase == IdentifyPhase.Ready }
        assertEquals(listOf("openssl-arm64" to 2, "libcxx-ndk-arm64" to 1), state.libraries)
        assertTrue("nothing is named unasked", named.isEmpty())

        identifier.toggle("openssl-arm64")
        assertEquals(listOf(0x20L), state.chosen.map { it.address })
        identifier.apply()
        until("names") { state.phase == IdentifyPhase.Named(1) }
        assertEquals(listOf(0x20L), named)
    }

    @Test
    fun `nothing chosen names nothing`() {
        identifier.show()
        until("result") { state.phase == IdentifyPhase.Ready }
        state.libraries.forEach { identifier.toggle(it.first) }
        identifier.apply()
        assertEquals(IdentifyPhase.Ready, state.phase)
        assertTrue(named.isEmpty())
    }

    @Test
    fun `closing the sheet stops the search`() {
        hold = CountDownLatch(1)
        identifier.show()
        identifier.hide()
        assertEquals(setOf(1L), cancelled.toSet())
        assertFalse(state.visible)
        hold = null
        identifier.show()
        until("result") { state.phase == IdentifyPhase.Ready }
        assertEquals(3, state.matches.size)
    }

    @Test
    fun `errors are shown and can be retried`() {
        report = IdentifyReport(error = "no matching signature library")
        identifier.show()
        until("error") { state.phase == IdentifyPhase.Failed("no matching signature library") }
        report = IdentifyReport(considered = 9, matches = matches)
        identifier.show()
        until("result") { state.phase == IdentifyPhase.Ready }
        accept = false
        identifier.apply()
        until("refusal") { state.phase is IdentifyPhase.Failed }
    }

    @Test
    fun `names for a closed file do not reach the next one`() {
        identifier.show()
        until("result") { state.phase == IdentifyPhase.Ready }
        // The engine is busy, so the naming has to wait for its turn.
        val busy = CountDownLatch(1)
        native.executor.execute { busy.await() }
        identifier.apply()
        assertEquals(IdentifyPhase.Naming, state.phase)
        Thread.sleep(30)
        identifier.close()
        busy.countDown()
        Thread.sleep(50)
        assertTrue(named.isEmpty())
        assertEquals(IdentifyState(), state)
    }

    @Test
    fun `a picked file is searched alone, and again on retry`() {
        report = IdentifyReport(error = "not a signature file")
        val picked = PickedSignatures("mine", "{}")
        identifier.show(picked)
        until("the answer") { state.phase is IdentifyPhase.Failed }
        identifier.show(state.picked)
        until("the second answer") { asked.size == 2 && state.phase is IdentifyPhase.Failed }
        assertEquals(listOf("mine", "mine"), asked.toList())
        identifier.hide()
        identifier.show()
        until("the third answer") { asked.size == 3 }
        assertEquals(null, asked.last())
    }
}
