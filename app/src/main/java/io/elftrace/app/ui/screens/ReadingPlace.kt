package io.elftrace.app.ui.screens

import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch

/**
 * Keeps a list of addresses at [reading], the address the reader is at. The list
 * opens there, says where the user scrolls it to, and goes along when another
 * view of the same function is scrolled. [rows] are the first addresses of the
 * list's rows, rising.
 */
@Composable
internal fun FollowReading(state: LazyListState, rows: List<Long>, reading: MutableStateFlow<Long>, enabled: Boolean) {
    LaunchedEffect(rows, enabled) {
        if (!enabled || rows.isEmpty()) return@LaunchedEffect
        // The row this effect scrolled to itself, which is no news to the others.
        var own = -1
        coroutineScope {
            launch {
                reading.collect { address ->
                    val row = rowAt(rows, address) ?: return@collect
                    val shown = state.layoutInfo.visibleItemsInfo
                    // The user's own scrolling set it, or it can be seen as it is.
                    if (state.isScrollInProgress || row == state.firstVisibleItemIndex) return@collect
                    if (own >= 0 && shown.any { it.index == row }) return@collect
                    own = row
                    state.scrollToItem(row)
                }
            }
            launch {
                snapshotFlow { state.firstVisibleItemIndex to state.isScrollInProgress }
                    .distinctUntilChanged()
                    .collect { (row, moving) ->
                        if (!moving || row == own) return@collect
                        own = row
                        rows.getOrNull(row)?.let { reading.value = it }
                    }
            }
        }
    }
}

/** The row that holds [address], or null when it lies before the first or far behind the last. */
internal fun rowAt(rows: List<Long>, address: Long): Int? {
    if (rows.isEmpty() || address < rows.first() || address > rows.last() + LAST_ROW_BYTES) return null
    val found = rows.binarySearch(address)
    return if (found >= 0) found else -found - 2
}

private const val LAST_ROW_BYTES = 16
