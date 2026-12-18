package io.elftrace.app.ui

import android.content.res.Configuration
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration

/**
 * How the shell should compose itself for the current window.
 *
 * Landscape on a wide screen is short and wide: a bottom bar costs a fifth of
 * the height for four items that fit in a rail, and a single stretched column
 * wastes the width. Both rules live here so the shell and the screens agree,
 * and so they can be tested without a device.
 */
data class WindowLayout(
    val widthDp: Int,
    val heightDp: Int,
    val isLandscape: Boolean
) {
    /**
     * Landscape is just the portrait screen turned on its side, so the only
     * thing the layout still reacts to is a window too short to stack the
     * header and file cards above the symbol list.
     */
    val isShort: Boolean get() = heightDp < SHORT_MAX_HEIGHT_DP

    companion object {
        const val SHORT_MAX_HEIGHT_DP = 520
    }
}

/** Pure rule, kept apart from the composable so it can be unit-tested. */
fun windowLayout(widthDp: Int, heightDp: Int): WindowLayout =
    WindowLayout(widthDp = widthDp, heightDp = heightDp, isLandscape = widthDp > heightDp)

/** Reads the current window from the configuration; safe in previews and tests. */
@Composable
fun rememberWindowLayout(): WindowLayout {
    val configuration = LocalConfiguration.current
    return remember(
        configuration.screenWidthDp,
        configuration.screenHeightDp,
        configuration.orientation
    ) {
        WindowLayout(
            widthDp = configuration.screenWidthDp,
            heightDp = configuration.screenHeightDp,
            isLandscape = configuration.orientation == Configuration.ORIENTATION_LANDSCAPE
        )
    }
}
