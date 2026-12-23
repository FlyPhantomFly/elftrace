package io.elftrace.app.viewmodel

import io.elftrace.app.core.models.PatchIdea
import io.elftrace.app.core.models.PatchPlan
import io.elftrace.app.core.models.PatchPreview
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The Assemble dialog's state against an engine that records what it is asked. */
class InstructionEditorTest {
    private val asked: MutableList<String> = Collections.synchronizedList(mutableListOf())

    @Volatile private var hold: CountDownLatch? = null

    private val engine = object : AssemblyEngine {
        override fun preview(address: Long, text: String): PatchPreview {
            asked += text
            if (text == "slow") hold?.await(5, TimeUnit.SECONDS)
            if (text == "crash") error("lost")
            if (text == "bad") return PatchPreview(error = "bad: unknown")
            return PatchPreview(plan = PatchPlan(address = address, text = listOf(text)))
        }

        override fun ideas(address: Long): List<PatchIdea> {
            if (address == 1L) hold?.await(5, TimeUnit.SECONDS)
            if (address == 3L) error("lost")
            return listOf(PatchIdea("skip", "nop $address"))
        }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val editor = InstructionEditor(scope, engine, Dispatchers.IO, pause = 40)

    @After
    fun stop() = scope.cancel()

    private fun await(until: (InstructionEditorState) -> Boolean) =
        runBlocking { withTimeout(5_000) { editor.state.first(until) } }

    @Test
    fun `opening shows what the instruction does now`() {
        editor.open(0x40, "ret")
        val state = await { it.preview != null }
        assertTrue(state.visible && state.canApply)
        assertEquals(0x40L, state.preview?.plan?.address)
    }

    @Test
    fun `only the last of quick changes is assembled`() {
        editor.open(0x40, "ret")
        await { it.preview != null }
        "mov w0, #1".indices.forEach { editor.edit("mov w0, #1".take(it + 1)) }
        assertFalse("the old answer must not be applied", editor.state.value.canApply)
        await { it.canApply }
        assertEquals("ret", asked.first())
        assertEquals("mov w0, #1", asked.last())
        assertTrue(asked.toString(), asked.size <= 3)
    }

    @Test
    fun `a late answer to an older text is dropped`() {
        val latch = CountDownLatch(1)
        hold = latch
        editor.open(0x40, "slow")
        while ("slow" !in asked) Thread.sleep(5)
        editor.edit("nop")
        await { it.preview?.plan?.text == listOf("nop") }
        latch.countDown()
        Thread.sleep(100)
        assertEquals(listOf("nop"), editor.state.value.preview?.plan?.text)
    }

    @Test
    fun `errors keep the dialog open and block the patch`() {
        editor.open(0x40, "bad")
        assertFalse(await { it.preview != null }.canApply)
        editor.edit("crash")
        assertEquals("lost", await { it.preview?.error == "lost" }.preview?.error)
        editor.edit(" ")
        assertNull(editor.state.value.preview)
        assertFalse(editor.state.value.canApply)
        editor.edit("nop")
        await { it.canApply }
        editor.applying()
        assertFalse(editor.state.value.canApply)
        editor.refused("not mapped")
        assertTrue(editor.state.value.visible)
        assertEquals("not mapped", editor.state.value.preview?.error)
        editor.hide()
        assertFalse(editor.state.value.visible)
    }

    @Test
    fun `ideas belong to the instruction that is selected`() {
        val latch = CountDownLatch(1)
        hold = latch
        editor.select(1)
        editor.select(2)
        assertEquals("nop 2", await { it.ideas.isNotEmpty() }.ideas.single().instruction)
        latch.countDown()
        Thread.sleep(100)
        assertEquals(2L, editor.state.value.ideasFor)
        assertEquals("nop 2", editor.state.value.ideas.single().instruction)
        editor.select(3)
        Thread.sleep(100)
        assertTrue(editor.state.value.ideas.isEmpty())
        editor.reset()
        assertEquals(InstructionEditorState(), editor.state.value)
    }
}
