package io.elftrace.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.theme.FitRow
import io.elftrace.app.ui.theme.equalShares
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class FitRowTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun `items that fit get equal widths`() {
        assertEquals(listOf(100, 100, 100, 100), equalShares(listOf(10, 100, 40, 5), 400))
        assertEquals("rounding goes to the last", listOf(33, 33, 34), equalShares(listOf(1, 1, 1), 100))
    }

    @Test
    fun `a long word takes what it needs and the others share the rest`() {
        // 180 takes its width; 80 then exceeds a third of the rest and takes its own.
        assertEquals(listOf(70, 180, 70, 80), equalShares(listOf(60, 180, 30, 80), 400))
        assertEquals(listOf(200, 100, 100), equalShares(listOf(200, 50, 50), 400))
        assertEquals(listOf(200, 200), equalShares(listOf(200, 200), 400))
    }

    @Test
    fun `what no longer fits goes onto a further row`() {
        compose.setContent {
            FitRow(Modifier.width(200.dp)) {
                Box(Modifier.size(120.dp, 20.dp).testTag("first"))
                Box(Modifier.size(100.dp, 20.dp).testTag("second"))
                Box(Modifier.height(20.dp).testTag("third"))
            }
        }
        val first = compose.onNodeWithTag("first").getBoundsInRoot()
        val second = compose.onNodeWithTag("second").getBoundsInRoot()
        val third = compose.onNodeWithTag("third").getBoundsInRoot()
        assertTrue("the second is below the first", second.top >= first.bottom)
        assertEquals("the third shares the second's row", second.top, third.top)
    }
}
