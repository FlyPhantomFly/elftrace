package io.elftrace.app.ui.screens

import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import io.elftrace.app.ui.components.HistoryButtons
import io.elftrace.app.viewmodel.ELFTraceViewModel

/** [HistoryButtons] over the open file, for the header of a code tab. */
@Composable
internal fun CodeHistory(viewModel: ELFTraceViewModel) {
    val trail by viewModel.trail.state.collectAsState()
    // Read again when another function is shown.
    val address by viewModel.currentAddress.collectAsState()
    val function by viewModel.hermesSelected.collectAsState()
    val here = viewModel.here().copy(address = address, bundleFunction = function?.id)
    HistoryButtons(
        canBack = trail.canStepBack(here),
        canForward = trail.canStepForward(here),
        recent = { viewModel.trail.recent(viewModel.here()) },
        onBack = { viewModel.goBack() },
        onForward = { viewModel.goForward() },
        onOpen = viewModel::openPlace
    )
}
