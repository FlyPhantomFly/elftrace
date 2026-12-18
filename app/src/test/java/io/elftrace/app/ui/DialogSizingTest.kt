package io.elftrace.app.ui

import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.theme.dialogMaxHeight
import org.junit.Assert.assertEquals
import org.junit.Test

class DialogSizingTest {

    @Test
    fun `tall window is capped by the absolute maximum`() {
        assertEquals(520.dp, dialogMaxHeight(1200.dp))
    }

    @Test
    fun `short window keeps a margin around the card`() {
        assertEquals(272f, dialogMaxHeight(400.dp).value, 0.01f)
    }

    @Test
    fun `explicit fraction and maximum are honoured`() {
        assertEquals(260.dp, dialogMaxHeight(1000.dp, fraction = 0.5f, max = 260.dp))
    }
}
