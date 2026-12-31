package io.elftrace.app.ui.components

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import io.elftrace.app.core.Messages

internal const val LEAVE_HINT = "Press back again to leave ELFTrace"

/**
 * On the start screen the first Back only says how to leave. While the message
 * bar shows that, the handler is off and the next Back is Android's, which
 * leaves the app. Compose it before every other Back handler, so they come first.
 */
@Composable
fun LeaveOnSecondBack(atStart: Boolean) {
    val message by Messages.current.collectAsState()
    BackHandler(enabled = atStart && message?.text != LEAVE_HINT) {
        Messages.show(LEAVE_HINT, error = false)
    }
}
