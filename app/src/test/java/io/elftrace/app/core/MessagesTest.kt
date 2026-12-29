package io.elftrace.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class MessagesTest {
    @Test
    fun `what went wrong stays and what went well goes`() {
        listOf(
            "Error: no such function", "Could not read the file", "This link cannot be opened",
            "Export failed: disk full", "The copy of that file is gone. Open the file again."
        ).forEach { assertTrue(it, Messages.isFailure(it)) }
        listOf("Copied", "Saved to Download/x.so", "Patched 4 bytes", "3 errors found in the log").forEach {
            assertFalse(it, Messages.isFailure(it))
        }
    }

    @Test
    fun `only the message that is shown can be dismissed`() {
        Messages.show("first")
        val first = Messages.current.value!!
        Messages.show("second")
        Messages.dismiss(first.id)
        assertEquals("second", Messages.current.value?.text)
        Messages.dismiss(Messages.current.value!!.id)
        assertNull(Messages.current.value)
    }
}
