package io.elftrace.app.ui

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.text.BasicText
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.screens.FollowReading
import io.elftrace.app.ui.screens.rowAt
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class ReadingPlaceTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun `an address belongs to the row that starts at or before it`() {
        val rows = listOf(0x100L, 0x110L, 0x120L)
        assertEquals(0, rowAt(rows, 0x100))
        assertEquals(1, rowAt(rows, 0x11F))
        assertEquals(2, rowAt(rows, 0x12C))
        assertNull(rowAt(rows, 0xFF))
        assertNull(rowAt(rows, 0x200))
        assertNull(rowAt(emptyList(), 0))
    }

    @Test
    fun `a list opens where the reader was and the other follows a scroll`() {
        val instructions = List(400) { 0x1000L + it * 4 }
        val hex = List(100) { 0x1000L + it * 16 }
        val reading = MutableStateFlow(0x1000L + 100 * 4)
        val first = LazyListState()
        val second = LazyListState()
        compose.setContent {
            Row {
                listOf(Triple("code", first, instructions), Triple("hex", second, hex)).forEach { (tag, state, rows) ->
                    FollowReading(state, rows, reading, enabled = true)
                    LazyColumn(Modifier.size(100.dp, 200.dp).testTag(tag), state) {
                        items(rows.size) { BasicText("$it", Modifier.height(20.dp)) }
                    }
                }
            }
        }
        compose.waitForIdle()
        assertEquals(100, first.firstVisibleItemIndex)
        assertEquals(25, second.firstVisibleItemIndex)
        compose.onNodeWithTag("code").performTouchInput { swipeUp() }
        compose.waitForIdle()
        val at = first.firstVisibleItemIndex
        assertTrue("scrolled to $at", at > 102)
        assertEquals(instructions[at], reading.value)
        assertTrue(second.layoutInfo.visibleItemsInfo.any { it.index == at / 4 })
    }
}
