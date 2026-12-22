package io.elftrace.app.ui.screens

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.rememberWindowLayout
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.rememberMomentumFlingBehavior
import io.elftrace.app.viewmodel.ELFTraceViewModel
import kotlinx.coroutines.delay
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.RowSelection
import io.elftrace.app.ui.SelectionAction
import io.elftrace.app.ui.SelectionBar
import io.elftrace.app.ui.copyText
import io.elftrace.app.viewmodel.KeyCommand
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester

/**
 * The function list under the bundle bar in Files.
 *
 * A Hermes bundle runs to tens of thousands of functions, so the list is one
 * page (5,000) from the native side and the search box re-queries the native
 * table with the term instead of filtering just the loaded page.
 */
@Composable
fun HermesFunctionList(viewModel: ELFTraceViewModel, modifier: Modifier = Modifier) {
    val colors = LocalELFTraceColors.current
    val functions by viewModel.hermesFunctions.collectAsState()
    val total by viewModel.hermesFunctionTotal.collectAsState()
    val selected by viewModel.hermesSelected.collectAsState()
    val windowLayout = rememberWindowLayout()
    val focusManager = LocalFocusManager.current
    var showSearch by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var focused by remember { mutableStateOf(false) }
    val requester = remember { FocusRequester() }
    var searchFocus by remember { mutableIntStateOf(0) }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.SearchFunctions) {
        showSearch = true
        searchFocus++
    }
    LaunchedEffect(searchFocus) { if (searchFocus > 0) requester.requestFocus() }
    val picked = remember(viewModel.currentFileName.collectAsState().value) { RowSelection<Int>() }
    val modifiers = LocalWindowInfo.current.keyboardModifiers
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    // Only what is loaded can be copied: a filter may have replaced picked rows.
    LaunchedEffect(functions) { picked.keep(functions.mapTo(HashSet()) { it.id }) }
    val copyPicked = {
        val rows = functions.filter { it.id in picked }
        copyText(
            context, clipboard,
            rows.joinToString("\n") { "#${it.id}  ${it.name.ifBlank { "fn_${it.id}" }}" },
            "Copied ${plural(rows.size, "function")}"
        )
        picked.clear()
    }
    OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = picked.active, action = copyPicked)

    LaunchedEffect(query) {
        if (query.isNotBlank()) {
            delay(250)
            viewModel.searchHermesFunctions(query)
        } else {
            viewModel.searchHermesFunctions("")
        }
    }

    Column(modifier = modifier.fillMaxWidth()) {
        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Eyebrow("FUNCTIONS")
            Spacer(Modifier.width(8.dp))
            Text(
                text = if (total > functions.size) {
                    "showing ${formatCount(functions.size)} of ${formatCount(total)}"
                } else {
                    formatCount(total)
                },
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                maxLines = 1
            )
            Spacer(Modifier.weight(1f))
            IconButton(onClick = {
                showSearch = !showSearch
                if (showSearch) {
                    searchFocus++
                } else {
                    query = ""
                    focusManager.clearFocus()
                }
            }, modifier = Modifier.size(36.dp)) {
                Icon(
                    if (showSearch) Icons.Default.Close else Icons.Default.Search,
                    contentDescription = if (showSearch) "Close Search" else "Search",
                    tint = colors.primary,
                    modifier = Modifier.size(20.dp)
                )
            }
        }

        if (showSearch) {
            Spacer(Modifier.height(4.dp))
            BasicTextField(
                value = query,
                onValueChange = { query = it },
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(
                    fontSize = 14.sp,
                    color = colors.textPrimary
                ),
                cursorBrush = SolidColor(colors.primary),
                keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                    imeAction = ImeAction.Search
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .focusRequester(requester)
                    .onFocusChanged { focused = it.isFocused },
                decorationBox = { inner ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(44.dp)
                            .border(
                                1.dp,
                                if (focused) colors.primary else colors.border,
                                RoundedCornerShape(10.dp)
                            )
                            .padding(horizontal = 12.dp)
                    ) {
                        Icon(
                            Icons.Default.Search,
                            contentDescription = null,
                            tint = colors.primary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Box(Modifier.weight(1f)) {
                            if (query.isEmpty()) {
                                Text(
                                    "Search Function or Id",
                                    fontSize = 13.sp,
                                    color = colors.textSecondary
                                )
                            }
                            inner()
                        }
                    }
                }
            )
        }

        Spacer(Modifier.height(4.dp))
        SelectionBar(picked, Modifier.padding(bottom = 4.dp)) { SelectionAction("Copy", copyPicked) }

        LazyColumn(
            modifier = if (windowLayout.isShort) {
                Modifier.fillMaxWidth().height(280.dp)
            } else {
                Modifier.fillMaxSize()
            },
            flingBehavior = rememberMomentumFlingBehavior(),
            verticalArrangement = Arrangement.spacedBy(1.dp)
        ) {
            items(functions, key = { it.id }, contentType = { "function" }) { fn ->
                FlatRow(
                    onClick = {
                        picked.click(fn.id, modifiers, order = { functions.map { it.id } }) {
                            viewModel.selectHermesFunction(fn.id)
                            viewModel.codeSubTab.value = 0
                            viewModel.showCode()
                        }
                    },
                    onLongClick = { picked.toggle(fn.id) },
                    onLongClickLabel = "Select",
                    onClickLabel = "Open ${fn.name.ifBlank { "function ${fn.id}" }}",
                    selected = if (picked.active) fn.id in picked else selected?.id == fn.id,
                    selectionBar = picked.active
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = fn.name.ifBlank { "fn_${fn.id}" },
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "fn #${fn.id}   ${plural(fn.paramCount, "param")}   ${fn.size} B",
                            color = colors.textSecondary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            maxLines = 1
                        )
                    }
                }
            }

            if (functions.isEmpty()) {
                item {
                    Column(modifier = Modifier.fillMaxWidth().padding(horizontal = 9.dp, vertical = 24.dp)) {
                        Eyebrow("NO MATCH")
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = if (query.isBlank()) {
                                "This bundle has no functions."
                            } else {
                                "No function matches \"$query\"."
                            },
                            color = colors.textSecondary,
                            fontSize = 12.sp
                        )
                    }
                }
            }
        }
    }
}

/** 12,345-style counts so a 60k bundle stays one glance. */
internal fun formatCount(n: Int): String = "%,d".format(java.util.Locale.US, n)
