package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.SecurityFinding
import io.elftrace.app.core.models.SecurityReport
import io.elftrace.app.core.models.SecurityScan
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Runnable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityCheckTest {
    private var reply: () -> SecurityReport = {
        SecurityReport(SecurityScan(listOf(SecurityFinding(name = "ptrace() API Call"))))
    }
    private var checks = 0
    private val cancelled = mutableListOf<Long>()
    private val held = ArrayDeque<Runnable>()
    private val check = SecurityCheck(
        CoroutineScope(Dispatchers.Unconfined),
        object : SecurityEngine {
            private var tokens = 0L
            override fun check(token: Long) = reply().also { checks++ }
            override fun newToken() = ++tokens
            override fun cancel(token: Long) { cancelled += token }
        },
        object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) { held += block }
        }
    )
    private val state get() = check.state.value

    private fun release() {
        while (held.isNotEmpty()) held.removeFirst().run()
    }

    @Test
    fun `the library is read once, and again after a change`() {
        check.show()
        check.show()
        assertTrue(state.loading)
        release()
        check.show()
        release()
        assertEquals(1, checks)
        assertEquals("ptrace() API Call", state.value?.scan?.findings?.single()?.name)
        check.clear()
        assertNull(state.value)
        check.show()
        release()
        assertEquals(2, checks)
    }

    @Test
    fun `a failure is shown and not tried again by itself`() {
        reply = { SecurityReport(error = "damaged") }
        check.show()
        release()
        check.show()
        release()
        assertEquals("damaged" to 1, state.error to checks)
        reply = { throw IllegalStateException("gone") }
        check.start()
        release()
        assertEquals("gone", state.error)
    }

    @Test
    fun `an answer about the previous library is dropped`() {
        check.show()
        check.clear()
        assertEquals(listOf(1L), cancelled)
        release()
        assertEquals(Loadable<SecurityReport>(), state)
    }
}
