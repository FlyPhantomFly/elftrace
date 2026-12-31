package io.elftrace.app.viewmodel

import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * The Hex list goes to the address the reader is at. A jump that only loaded
 * the new bytes left the list where it was scrolled to.
 */
@RunWith(RobolectricTestRunner::class)
class HexJumpTest {
    @Test
    fun `a jump moves the reading place to the address`() {
        val model = ELFTraceViewModel(ApplicationProvider.getApplicationContext())
        model.readingAt.value = 0x1000
        model.jumpHex(0x685)
        assertEquals(0x685L, model.readingAt.value)
        model.jumpHex(-16)
        assertEquals(0L, model.readingAt.value)
    }
}
