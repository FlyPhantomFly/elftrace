package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.InstalledApp
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SelectableChip
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.tr

/** The apps to open one of; [apps] is null while they are looked up. */
@Composable
internal fun InstalledAppsCard(apps: List<InstalledApp>?, onOpen: (InstalledApp) -> Unit, onCancel: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val field = rememberSaveable(saver = TextFieldState.Saver) { TextFieldState() }
    var system by rememberSaveable { mutableStateOf(false) }
    val text = field.text.toString().trim()
    val found = remember(apps, text) {
        apps.orEmpty().filter { it.label.contains(text, ignoreCase = true) || it.pkg.contains(text, ignoreCase = true) }
    }
    val shown = found.filter { it.system == system }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight(max = 640.dp))
    ) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
            Text(tr("Installed Apps"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
            FilterField(field, "Filter by name or package", Modifier.padding(top = 8.dp))
            if (apps != null) {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SelectableChip(tr("Installed %s", found.count { !it.system }), !system, { system = false })
                    SelectableChip(tr("System %s", found.count { it.system }), system, { system = true })
                }
            }
            if (shown.isEmpty()) {
                Text(
                    if (apps == null) "Looking for apps" else "Nothing matches.",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(vertical = 12.dp)
                )
            }
            LazyColumn(Modifier.weight(1f, fill = false)) {
                items(shown, key = { it.pkg }) { app ->
                    FlatRow(onClick = { onOpen(app) }, onClickLabel = "Open the package") {
                        Box(
                            modifier = Modifier
                                .size(38.dp)
                                .clip(RoundedCornerShape(9.dp))
                                .background(colors.card),
                            contentAlignment = Alignment.Center
                        ) {
                            val icon = app.icon
                            if (icon != null) {
                                Image(
                                    bitmap = icon,
                                    contentDescription = null,
                                    contentScale = ContentScale.Crop,
                                    modifier = Modifier.size(36.dp).clip(RoundedCornerShape(8.dp))
                                )
                            } else {
                                Icon(
                                    Icons.Default.Android,
                                    contentDescription = null,
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                        }
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                app.label,
                                color = colors.textPrimary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                app.pkg,
                                color = colors.textSecondary,
                                fontFamily = LocalCodeFontFamily.current,
                                fontSize = SmallText,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
            DialogFooter { DialogSecondaryButton("Cancel", onClick = onCancel) }
        }
    }
}
