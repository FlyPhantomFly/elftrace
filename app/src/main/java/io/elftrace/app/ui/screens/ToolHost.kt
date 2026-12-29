package io.elftrace.app.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import io.elftrace.app.core.InputCache
import io.elftrace.app.core.Messages
import io.elftrace.app.viewmodel.ANALYSIS_TAB_SECURITY
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.ExportPhase
import io.elftrace.app.viewmodel.Screen
import io.elftrace.app.viewmodel.Tool
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The sheets and file pickers of the tools, over whichever screen is shown. The
 * pickers are registered all the time: their answer must find them again after
 * the activity was recreated.
 */
@Composable
internal fun ToolHost(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val tools = viewModel.tools
    val sheet by tools.sheet.collectAsState()
    val elfInfo by viewModel.elfInfo.collectAsState()
    val bundle by viewModel.hermesSummary.collectAsState()
    val apkSource by viewModel.apkSource.collectAsState()
    var diffPath by rememberSaveable { mutableStateOf<String?>(null) }

    val il2cppPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let { picked ->
            scope.launch(Dispatchers.IO) {
                try {
                    val name = InputCache.displayName(context, picked)
                    val file = InputCache.storeUri(context, picked, name, InputCache.SCRIPT_FOLDER)
                    viewModel.resolveIl2CppMetadata(file.absolutePath) { count, kept ->
                        val result = when {
                            count > 0 && kept -> "Resolved $count Il2Cpp methods"
                            count > 0 -> "Resolved $count Il2Cpp methods, but could not keep them for next time"
                            count == 0 -> "Metadata validated (use script.json for symbols)"
                            else -> "Failed to load Il2Cpp metadata"
                        }
                        if (count > 0) tools.report(Tool.Il2Cpp, plural(count, "name"))
                        Messages.show(result)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Messages.show("Failed to read file: ${e.message}")
                }
            }
        }
    }
    val signaturePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let { viewModel.applySignatureFile(context, it) { error -> Messages.show(error, error = true) } }
    }
    // The second build goes into a cache folder of its own, so the report can
    // read both files while the first stays open.
    val diffPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let { picked ->
            scope.launch(Dispatchers.IO) {
                try {
                    val file = copyForDiff(context, picked)
                    withContext(Dispatchers.Main) { diffPath = file?.absolutePath }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Messages.show("Failed to read the second build: ${e.message}")
                }
            }
        }
    }

    // Tools that show their answer elsewhere only pass through here.
    LaunchedEffect(sheet) {
        when (sheet) {
            Tool.Security -> {
                viewModel.analysisSubTab.value = ANALYSIS_TAB_SECURITY
                viewModel.navigateTo(Screen.Analysis)
            }
            Tool.Recover -> viewModel.recoverFunctions { result ->
                val partial = if (result.truncated) " — partial scan" else ""
                val said = when {
                    result.error != null -> result.error
                    result.added == 0 -> "No new functions$partial"
                    else -> "Recovered ${plural(result.added, "new function")}$partial"
                }
                if (result.error == null) tools.report(Tool.Recover, plural(result.added, "new function"))
                Messages.show(said, error = result.error != null)
            }
            Tool.Libraries -> viewModel.functionIdentifier.show()
            Tool.Il2Cpp -> il2cppPicker.launch(arrayOf("application/json", "*/*"))
            Tool.Signatures -> signaturePicker.launch(arrayOf("*/*"))
            Tool.CrashReport -> viewModel.crashReader.show()
            else -> return@LaunchedEffect
        }
        tools.close()
    }

    when (sheet) {
        Tool.CallGraph -> CallGraphSheet(viewModel, onDismiss = tools::close)
        Tool.StringHeat -> StringHeatSheet(viewModel, onDismiss = tools::close)
        Tool.Clones -> CloneSheet(viewModel, onDismiss = tools::close)
        Tool.Deobfuscation -> DeobfToolkitSheet(viewModel, onDismiss = tools::close)
        Tool.NativeLinks -> apkSource?.let { source ->
            val links by viewModel.nativeLinks.collectAsState()
            val loading by viewModel.nativeLinksLoading.collectAsState()
            val error by viewModel.nativeLinksError.collectAsState()
            val opening by viewModel.nativeLinkOpening.collectAsState()
            val jump by viewModel.nativeLinkJump.collectAsState()
            val jumpBefore = remember { jump }
            LaunchedEffect(source.key) { if (links == null && !loading) viewModel.loadNativeLinks() }
            // A row that landed in Disasm closes the sheet.
            LaunchedEffect(jump) { if (jump != jumpBefore) tools.close() }
            NativeLinksDialog(
                label = source.label,
                report = links,
                loading = loading,
                error = error,
                opening = opening,
                onRetry = { viewModel.loadNativeLinks() },
                onOpen = { viewModel.openNativeLink(it) },
                onDismiss = tools::close
            )
        }
        Tool.CompareBuilds -> if (elfInfo != null || bundle != null) {
            val report by viewModel.buildDiff.collectAsState()
            val loading by viewModel.buildDiffLoading.collectAsState()
            val error by viewModel.buildDiffError.collectAsState()
            BuildDiffDialog(
                fileKind = if (elfInfo != null) ".so" else "bundle",
                report = report,
                loading = loading,
                error = error,
                pickedPath = diffPath,
                onPickOther = { diffPicker.launch(arrayOf("*/*")) },
                onRun = { diffPath?.let { path -> viewModel.compareBuilds(path) } },
                onDismiss = {
                    tools.close()
                    viewModel.clearBuildDiff()
                }
            )
        }
        else -> Unit
    }

    val identify by viewModel.functionIdentifier.state.collectAsState()
    IdentifyDialog(identify, viewModel.functionIdentifier)

    val export by viewModel.codeExporter.state.collectAsState()
    CodeExportDialog(export, viewModel.codeExporter)
    // An export that ends behind a closed sheet still says how it went.
    LaunchedEffect(export.phase) {
        if (export.visible) return@LaunchedEffect
        when (val phase = export.phase) {
            is ExportPhase.Done -> Messages.show("Saved to ${phase.path}")
            is ExportPhase.Failed -> Messages.show("The export failed: ${phase.message}", error = true)
            else -> Unit
        }
    }

    val crash by viewModel.crashReader.state.collectAsState()
    val crashFile = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        uri?.let(viewModel::readCrashFile)
    }
    CrashReportDialog(
        crash,
        CrashActions(
            edit = viewModel.crashReader::edit,
            read = { viewModel.crashReader.read() },
            openFile = { crashFile.launch("*/*") },
            again = viewModel.crashReader::again,
            code = { viewModel.openCrashPlace(it.address, it.function) },
            path = viewModel.crashReader::path,
            closePath = viewModel.crashReader::closePath,
            open = { viewModel.openCrashPlace(it, null) },
            hide = viewModel.crashReader::hide
        )
    )
}
