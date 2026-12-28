package io.elftrace.app.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.constrainHeight
import androidx.compose.ui.unit.dp

/**
 * Items side by side in equal widths, as `weight(1f)` gives, except that none
 * gets narrower than its longest word: with large text or a long translation
 * that item takes more, and what no longer fits goes onto a further row.
 */
@Composable
fun FitRow(modifier: Modifier = Modifier, spacing: Dp = 0.dp, content: @Composable () -> Unit) {
    Layout(content, modifier) { measurables, constraints ->
        val gap = spacing.roundToPx()
        val width = constraints.maxWidth
        val least = measurables.map { it.minIntrinsicWidth(constraints.maxHeight).coerceAtMost(width) }
        val rows = mutableListOf<MutableList<Int>>()
        var used = 0
        least.forEachIndexed { index, need ->
            if (rows.isEmpty() || used + gap + need > width) {
                rows += mutableListOf(index)
                used = need
            } else {
                rows.last() += index
                used += gap + need
            }
        }
        val placed = rows.map { row ->
            val widths = equalShares(row.map { least[it] }, width - gap * (row.size - 1))
            val natural = row.indices.map { measurables[row[it]].maxIntrinsicHeight(widths[it]) }
            val tallest = natural.maxOrNull() ?: 0
            row.indices.map {
                // Stretch only a shorter item. A height forced on all would also
                // grow a button's drawn shape to the size of its touch area.
                val floor = if (natural[it] < tallest) tallest else 0
                measurables[row[it]].measure(Constraints(widths[it], widths[it], floor, Constraints.Infinity))
            }
        }
        val heights = placed.map { row -> row.maxOf { it.height } }
        layout(width, constraints.constrainHeight(heights.sum() + gap * (heights.size - 1).coerceAtLeast(0))) {
            var y = 0
            placed.forEachIndexed { index, row ->
                var x = 0
                row.forEach {
                    it.placeRelative(x, y)
                    x += it.width + gap
                }
                y += heights[index] + gap
            }
        }
    }
}

/** [space] split equally, but no part below its [least]; those that need more take it first. */
internal fun equalShares(least: List<Int>, space: Int): List<Int> {
    val wide = mutableSetOf<Int>()
    while (true) {
        val free = least.indices.filter { it !in wide }
        if (free.isEmpty()) return least
        val left = space - wide.sumOf { least[it] }
        val share = left / free.size
        val over = free.filter { least[it] > share }
        if (over.isEmpty()) {
            // The pixels lost to rounding go to the last free part.
            val extra = left - share * free.size
            return least.indices.map {
                if (it in wide) least[it] else share + if (it == free.last()) extra else 0
            }
        }
        wide += over
    }
}
