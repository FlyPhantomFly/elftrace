package io.elftrace.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.touchTarget
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.Place

/** Back and forward through the code that was read. A long press on Back lists the places. */
@Composable
internal fun HistoryButtons(
    canBack: Boolean,
    canForward: Boolean,
    recent: () -> List<Place>,
    onBack: () -> Unit,
    onForward: () -> Unit,
    onOpen: (Place) -> Unit,
    modifier: Modifier = Modifier
) {
    if (!canBack && !canForward) return
    val colors = LocalELFTraceColors.current
    var places by remember { mutableStateOf<List<Place>?>(null) }
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Box {
            Box(
                Modifier
                    .size(touchTarget())
                    .clip(CircleShape)
                    .combinedClickable(
                        role = Role.Button,
                        onClickLabel = tr("Back"),
                        onLongClickLabel = tr("Recent places"),
                        onLongClick = { places = recent() },
                        onClick = { if (canBack) onBack() else places = recent() }
                    ),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = tr("Back to previous function"),
                    tint = if (canBack) colors.primary else colors.textSecondary,
                    modifier = Modifier.size(18.dp)
                )
            }
            DropdownMenu(
                expanded = places != null,
                onDismissRequest = { places = null },
                containerColor = colors.card,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, colors.border)
            ) {
                places.orEmpty().forEach { place ->
                    DropdownMenuItem(
                        text = {
                            Column {
                                Text(
                                    place.name.ifEmpty { "sub_%08X".format(place.address) },
                                    color = colors.textPrimary,
                                    fontSize = 13.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    "0x%08X".format(place.address),
                                    color = colors.address,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = SmallText
                                )
                            }
                        },
                        onClick = {
                            places = null
                            onOpen(place)
                        }
                    )
                }
            }
        }
        if (canForward) {
            Box(
                Modifier.size(touchTarget()).clip(CircleShape).combinedClickable(role = Role.Button, onClickLabel = tr("Forward"), onClick = onForward),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowForward,
                    contentDescription = tr("Forward to the next function"),
                    tint = colors.primary,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}
