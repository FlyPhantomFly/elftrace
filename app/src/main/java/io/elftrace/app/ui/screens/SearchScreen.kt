package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.CodeHit
import io.elftrace.app.core.CodeSearchQuery
import io.elftrace.app.core.SearchKind
import io.elftrace.app.ui.theme.ChoiceChip
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SelectableChip
import io.elftrace.app.ui.theme.rememberReportingFieldState
import io.elftrace.app.viewmodel.CodeSearchState
import io.elftrace.app.viewmodel.ELFTraceViewModel

/** The Analysis screen's Search tab: every function of the open library at once. */
@Composable
fun SearchScreen(viewModel: ELFTraceViewModel) {
    val state by viewModel.codeSearch.state.collectAsState()
    val info by viewModel.elfInfo.collectAsState()
    SearchPane(
        open = info != null,
        state = state,
        actions = SearchActions(
            edit = viewModel.codeSearch::edit,
            start = viewModel.codeSearch::start,
            stop = viewModel.codeSearch::stop,
            open = viewModel::openSearchHit
        )
    )
}

internal class SearchActions(
    val edit: ((CodeSearchQuery) -> CodeSearchQuery) -> Unit,
    val start: () -> Unit,
    val stop: () -> Unit,
    val open: (CodeHit, SearchKind) -> Unit
)

@Composable
internal fun SearchPane(open: Boolean, state: CodeSearchState, actions: SearchActions) {
    val colors = LocalELFTraceColors.current
    val query = state.query
    val field = rememberReportingFieldState(query.text) { text -> actions.edit { it.copy(text = text) } }
    Column(Modifier.fillMaxSize().background(colors.bg).padding(horizontal = 12.dp)) {
        if (!open) {
            SearchHint("Open a library to search all its functions at once.")
            return@Column
        }
        Spacer(Modifier.height(8.dp))
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            SearchKind.entries.forEach { kind ->
                ChoiceChip(kind.label, query.kind == kind, onClick = { actions.edit { it.copy(kind = kind) } })
            }
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            FilterField(
                state = field,
                placeholder = query.kind.hint,
                onSubmit = actions.start,
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(8.dp))
            if (state.running) {
                DialogSecondaryButton("Stop", onClick = actions.stop)
            } else {
                DialogPrimaryButton("Search", onClick = actions.start, enabled = query.text.isNotBlank())
            }
        }
        Row(
            Modifier.padding(top = 8.dp).horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            SelectableChip(
                "Unnamed functions too",
                query.all,
                onClick = { actions.edit { it.copy(all = !it.all) } }
            )
            if (query.kind == SearchKind.Text) {
                SelectableChip(
                    "Quick decompiler",
                    query.quick,
                    onClick = { actions.edit { it.copy(quick = !it.quick) } }
                )
            }
        }
        Progress(state)
        Results(state, actions)
    }
}

@Composable
private fun Progress(state: CodeSearchState) {
    val colors = LocalELFTraceColors.current
    val asked = state.asked ?: run {
        SearchHint(
            "Looks through every function: words in the decompiled code, an instruction, a number, " +
                "or calls to an imported function. Tap a result to open it."
        )
        return
    }
    val found = when (val n = state.hits.size + state.more) {
        0 -> "nothing found"
        1 -> "1 place"
        else -> "$n places"
    }
    val where = when {
        state.total == 0 -> "Finding the functions"
        state.running -> "Searched ${state.searched} of ${state.total} functions, $found"
        state.stopped -> "Stopped after ${state.searched} of ${state.total} functions, $found"
        else -> "Searched all ${state.total} functions, $found"
    }
    Text(
        where,
        color = colors.textSecondary,
        fontSize = 12.sp,
        modifier = Modifier.padding(start = 9.dp, top = 10.dp, bottom = 4.dp)
    )
    state.error?.let { Text(it, color = colors.fault, fontSize = 12.sp, modifier = Modifier.padding(start = 9.dp)) }
    if (state.more > 0) {
        SearchHint(
            "${state.more} more are not listed: a function shows its first 20, and the list stops at 2000. " +
                "Search for something narrower to see them."
        )
    }
    if (asked.kind == SearchKind.Text && state.running && !asked.quick) {
        SearchHint("Ghidra decompiles each function, which takes a while. Quick decompiler is much faster.")
    }
}

@Composable
private fun Results(state: CodeSearchState, actions: SearchActions) {
    val kind = state.asked?.kind ?: return
    val colors = LocalELFTraceColors.current
    LazyColumn(Modifier.fillMaxSize()) {
        state.hits.groupBy { it.function }.forEach { (function, hits) ->
            item(key = "f$function") {
                Eyebrow(
                    "${hits.first().name}  ${hits.size}",
                    Modifier.padding(start = 9.dp, top = 12.dp, bottom = 2.dp)
                )
            }
            itemsIndexed(hits, key = { index, _ -> "h$function:$index" }) { _, hit ->
                FlatRow(onClick = { actions.open(hit, kind) }, onClickLabel = "Open", dense = true) {
                    if (kind != SearchKind.Text) {
                        Text(
                            "%X".format(hit.address),
                            color = colors.address,
                            fontFamily = LocalCodeFontFamily.current,
                            fontSize = 11.sp,
                            modifier = Modifier.width(64.dp)
                        )
                    }
                    Text(
                        hit.line,
                        color = colors.textPrimary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Normal,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
        item { Box(Modifier.height(16.dp)) }
    }
}

@Composable
private fun SearchHint(text: String) = Text(
    text,
    color = LocalELFTraceColors.current.textSecondary,
    fontSize = 12.sp,
    lineHeight = 17.sp,
    modifier = Modifier.padding(horizontal = 9.dp, vertical = 8.dp)
)
