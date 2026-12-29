package io.elftrace.app.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.PackageComponent
import io.elftrace.app.core.models.PackageResource
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.MetaChip
import io.elftrace.app.ui.theme.MetaTone
import io.elftrace.app.ui.theme.SelectableChip
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.rememberReportingFieldState
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.PackageUiState

// What a package declares: its components and its resources.

private const val REACHABLE = "Reachable"

/** Components by name, link or authority; [kind] is a component kind or [REACHABLE]. */
internal fun filterComponents(all: List<PackageComponent>, text: String, kind: String?): List<PackageComponent> {
    val needle = text.trim()
    return all.filter { component ->
        when (kind) {
            null -> true
            REACHABLE -> component.exported
            else -> component.kind.removeSuffix("-alias") == kind
        } &&
            (listOf(component.name) + component.deepLinks + component.authorities)
                .any { it.contains(needle, ignoreCase = true) }
    }
}

@Composable
internal fun ComponentsPane(all: List<PackageComponent>, actions: PackageActions) {
    val field = rememberSaveable(saver = TextFieldState.Saver) { TextFieldState() }
    var kind by rememberSaveable { mutableStateOf<String?>(null) }
    var opened by rememberSaveable { mutableStateOf<String?>(null) }
    val text = field.text.toString()
    val shown = remember(all, text, kind) { filterComponents(all, text, kind) }
    Column(Modifier.fillMaxSize()) {
        Spacer(Modifier.height(4.dp))
        FilterField(field, "Filter by name, link or authority")
        val kinds = remember(all) {
            listOf("activity", "service", "receiver", "provider")
                .associateWith { filterComponents(all, "", it).size }
                .filterValues { it > 0 }
        }
        Chips {
            SelectableChip(tr("All %s", all.size), kind == null, { kind = null })
            SelectableChip("${tr(REACHABLE)} ${all.count { it.exported }}", kind == REACHABLE, { kind = REACHABLE })
            kinds.forEach { (name, count) ->
                SelectableChip("${name.replaceFirstChar(Char::uppercase)} $count", kind == name, { kind = name })
            }
        }
        if (shown.isEmpty()) {
            Note(if (all.isEmpty()) "This package declares none." else "Nothing matches.", Modifier.padding(9.dp))
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(shown, key = { "${it.kind} ${it.name}" }) { component ->
                val key = "${component.kind} ${component.name}"
                ComponentRow(component, key == opened, actions) { opened = if (opened == key) null else key }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun ComponentRow(component: PackageComponent, open: Boolean, actions: PackageActions, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    FlatRow(selected = open, onClick = onClick, onClickLabel = if (open) "Hide the details" else "Show the details") {
        Column(Modifier.weight(1f)) {
            Text(
                component.name.substringAfterLast('.'),
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 12.5.sp
            )
            Note(component.name.substringBeforeLast('.', ""))
            Row(Modifier.padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                MetaChip(component.kind, tone = MetaTone.Muted)
                if (component.launcher) MetaChip("launcher", tone = MetaTone.Muted)
                if (component.exported) {
                    MetaChip(if (component.permission == null) "any app" else "with permission", tone = MetaTone.Annotation)
                }
            }
            if (open) ComponentDetails(component, actions)
        }
    }
}

@Composable
private fun ComponentDetails(component: PackageComponent, actions: PackageActions) {
    Column(Modifier.padding(top = 6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (!component.exported) Note("Only this app can start it.")
        component.concerns.forEach { Note(it.replaceFirstChar(Char::uppercase)) }
        component.permission?.let { Note("Permission: $it") }
        component.readPermission?.let { Note("To read: $it") }
        component.writePermission?.let { Note("To write: $it") }
        component.process?.let { Note("Process: $it") }
        if (component.authorities.isNotEmpty()) Note("Authorities: ${component.authorities.joinToString()}")
        component.intentFilters.forEach { filter ->
            val parts = filter.actions + filter.categories.map { it.substringAfterLast('.') } + filter.data
            Note("Accepts: ${parts.joinToString()}")
        }
        // An alias has no class of its own.
        if (component.kind != "activity-alias") {
            DialogTextButton(
                "Open the class",
                onClick = { actions.openClass("L${component.name.replace('.', '/')};") },
                tint = LocalELFTraceColors.current.primary
            )
        }
    }
}

@Composable
internal fun ResourcesPane(state: PackageUiState, actions: PackageActions) {
    val colors = LocalELFTraceColors.current
    PagedPane(
        rows = state.resources,
        question = "${state.resourceType} ${state.resourceFilter}",
        filter = {
            FilterField(
                rememberReportingFieldState(state.resourceFilter, onChange = actions.filterResources),
                "Filter by name, or 0x7f010000"
            )
            if (state.resourceTypes.isNotEmpty()) {
                Chips {
                    SelectableChip("All", state.resourceType == null, { actions.chooseResourceType(null) })
                    state.resourceTypes.forEach { (type, count) ->
                        SelectableChip("$type $count", state.resourceType == type, { actions.chooseResourceType(type) })
                    }
                }
            }
        },
        noun = "resource" to "resources",
        loadingText = "Reading the resource table",
        filtered = state.resourceFilter.isNotBlank() || state.resourceType != null,
        actions = actions
    ) { row: PackageResource ->
        FlatRow {
            Column(Modifier.weight(1f)) {
                Text(
                    if (row.name == null) "(no name)" else "${row.type}/${row.name}",
                    color = colors.textPrimary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = 12.sp
                )
                SelectionContainer {
                    Text(
                        row.text ?: "(no value)",
                        color = colors.textSecondary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        maxLines = 8,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            Text(row.id, color = colors.address, fontFamily = LocalCodeFontFamily.current, fontSize = SmallText)
        }
    }
}

@Composable
private fun Chips(content: @Composable () -> Unit) = Row(
    Modifier.horizontalScroll(rememberScrollState()),
    horizontalArrangement = Arrangement.spacedBy(6.dp)
) { content() }

@Composable
private fun Note(text: String, modifier: Modifier = Modifier) {
    if (text.isEmpty()) return
    Text(
        text,
        color = LocalELFTraceColors.current.textSecondary,
        fontSize = 11.5.sp,
        lineHeight = 16.sp,
        modifier = modifier
    )
}
