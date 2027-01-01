package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.theme.CodeFont
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SelectableChip
import io.elftrace.app.ui.theme.touchIconSize
import io.elftrace.app.viewmodel.ByteSearchState

/** Bytes or text, and what came of the last try. */
@Composable
internal fun HexFindOptions(search: ByteSearchState, text: Boolean, onText: (Boolean) -> Unit) {
    val colors = LocalELFTraceColors.current
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            SelectableChip(label = "Bytes", selected = !text, onClick = { onText(false) })
            SelectableChip(label = "Text", selected = text, onClick = { onText(true) })
        }
        val note = if (search.searching) "Searching the library" else search.problem
        if (note != null) {
            Text(
                note,
                color = if (search.searching) colors.textSecondary else colors.fault,
                fontSize = 12.sp,
                lineHeight = 16.sp
            )
        }
    }
}

/** Where the search stands: which match is on screen, and the way to the others. */
@Composable
internal fun HexFindBar(search: ByteSearchState, onStep: (Int) -> Unit, onClose: () -> Unit) {
    if (search.matches.isEmpty()) return
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.surface, RoundedCornerShape(8.dp))
            .padding(start = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            search.query,
            color = colors.textPrimary,
            fontFamily = CodeFont.Mono.family,
            fontSize = 12.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        Text(
            "${search.index + 1} of ${search.matches.size}${if (search.truncated) "+" else ""}",
            color = colors.primary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 8.dp)
        )
        Step(Icons.Default.ChevronLeft, "Previous match", search.matches.size > 1) { onStep(-1) }
        Step(Icons.Default.ChevronRight, "Next match", search.matches.size > 1) { onStep(1) }
        Step(Icons.Default.Close, "Close the search", true, onClose)
    }
}

@Composable
private fun Step(icon: ImageVector, label: String, enabled: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    IconButton(onClick = onClick, enabled = enabled, modifier = Modifier.touchIconSize()) {
        Icon(
            icon,
            contentDescription = label,
            tint = if (enabled) colors.textPrimary else colors.textSecondary.copy(alpha = 0.4f),
            modifier = Modifier.size(18.dp)
        )
    }
}
