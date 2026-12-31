package io.elftrace.app.ui

import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import io.elftrace.app.core.Messages
import io.elftrace.app.ui.components.LEAVE_HINT
import io.elftrace.app.ui.components.LeaveOnSecondBack
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class LeaveOnSecondBackTest {
    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private var left = 0

    @After
    fun clear() {
        Messages.current.value?.let { Messages.dismiss(it.id) }
    }

    private fun show(atStart: Boolean) {
        // Stands for Android, which gets a Back that no handler of the app takes.
        compose.activity.onBackPressedDispatcher.addCallback(object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                left++
            }
        })
        compose.setContent { LeaveOnSecondBack(atStart) }
    }

    private fun back() {
        compose.runOnUiThread { compose.activity.onBackPressedDispatcher.onBackPressed() }
        compose.waitForIdle()
    }

    @Test
    fun theFirstBackSaysHowToLeaveAndTheSecondLeaves() {
        show(atStart = true)
        back()
        assertEquals(LEAVE_HINT, Messages.current.value?.text)
        assertEquals(0, left)
        back()
        assertEquals(1, left)
    }

    @Test
    fun aDismissedHintAsksAgain() {
        show(atStart = true)
        back()
        compose.runOnUiThread { Messages.dismiss(Messages.current.value!!.id) }
        compose.waitForIdle()
        back()
        assertEquals(0, left)
    }

    @Test
    fun awayFromTheStartScreenItStaysOutOfTheWay() {
        show(atStart = false)
        back()
        assertEquals(1, left)
        assertEquals(null, Messages.current.value)
    }
}
