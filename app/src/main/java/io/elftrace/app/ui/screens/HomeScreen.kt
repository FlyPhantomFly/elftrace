package io.elftrace.app.ui.screens

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.core.content.FileProvider
import io.elftrace.app.BuildConfig
import io.elftrace.app.core.AppLinks
import io.elftrace.app.core.AppUpdateChecker
import io.elftrace.app.core.GuideTopic
import io.elftrace.app.core.InputCache
import io.elftrace.app.core.InstalledApp
import io.elftrace.app.core.McpServer
import io.elftrace.app.core.Messages
import io.elftrace.app.core.UpdateNotification
import io.elftrace.app.core.UpdateSchedule
import io.elftrace.app.core.UpdateSettings
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.core.installedApps
import io.elftrace.app.core.models.NativeLinkRow
import io.elftrace.app.core.models.NativeLinksReport
import io.elftrace.app.core.models.addressHex
import io.elftrace.app.core.models.hexQueryOf
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.RowSelection
import io.elftrace.app.ui.SelectionAction
import io.elftrace.app.ui.SelectionBar
import io.elftrace.app.ui.components.SettingsDialog
import io.elftrace.app.ui.components.UpdateActions
import io.elftrace.app.ui.components.UpdateNotifyUi
import io.elftrace.app.ui.components.openSafeLink
import io.elftrace.app.ui.copyText
import io.elftrace.app.ui.rememberWindowLayout
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.touchIconSize
import io.elftrace.app.viewmodel.ApkSource
import io.elftrace.app.viewmodel.CodeName
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.KeyCommand
import io.elftrace.app.viewmodel.Load
import io.elftrace.app.viewmodel.Suggestion
import io.elftrace.app.viewmodel.SuggestionTarget
import io.elftrace.app.viewmodel.Tool
import io.elftrace.app.viewmodel.UpdateCheckState
import io.elftrace.app.viewmodel.suggestionsFor
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipInputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val COPY_GONE = "The copy of that file is gone. Open the file again: what you noted in it is kept."

data class ApkSoEntry(val entryName: String, val size: Long, val apkPath: String? = null)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val isDark by viewModel.isDarkMode.collectAsState()
    val coroutineScope = rememberCoroutineScope()

    val elfInfo by viewModel.elfInfo.collectAsState()
    val currentFileName by viewModel.currentFileName.collectAsState()
    val recentFiles by viewModel.recentFiles.state.collectAsState()
    val recentSessions = recentFiles.row
    val openRecent: (SessionRecord) -> Unit = remember(viewModel, context) {
        { session ->
            viewModel.openRecent(session) { ok ->
                if (!ok) {
                    Messages.show(COPY_GONE)
                }
            }
        }
    }
    val bookmarks by viewModel.bookmarks.collectAsState()
    val openError by viewModel.openError.collectAsState()
    val hermesSummary by viewModel.hermesSummary.collectAsState()
    val hermesError by viewModel.hermesError.collectAsState()
    val apkSource by viewModel.apkSource.collectAsState()
    val nativeLinkOpening by viewModel.nativeLinkOpening.collectAsState()
    val origin by viewModel.origin.collectAsState()
    val incomingFile by viewModel.incomingFile.collectAsState()
    val packageState by viewModel.packageBrowser.state.collectAsState()

    LaunchedEffect(openError) {
        openError?.let {
            Messages.show(it)
            viewModel.openError.value = null
        }
    }
    LaunchedEffect(hermesError) {
        hermesError?.let {
            Messages.show(it)
            viewModel.clearHermesError()
        }
    }
    val openFile by viewModel.currentFileName.collectAsState()
    // A new file starts unfiltered.
    val search = remember(openFile) { TextFieldState() }
    val searchQuery = search.text.toString()
    var showBookmarksDialog by remember { mutableStateOf(false) }
    var askedBookmark by remember { mutableStateOf<CodeName?>(null) }
    askedBookmark?.let { FunctionDialog(viewModel, it) { askedBookmark = null } }
    var apkSoList by remember { mutableStateOf<List<ApkSoEntry>>(emptyList()) }
    var showApkPicker by remember { mutableStateOf(false) }
    var isScanningApk by remember { mutableStateOf(false) }
    var isExtractingSo by remember { mutableStateOf(false) }
    var showInstalledPicker by remember { mutableStateOf(false) }
    var apps by remember { mutableStateOf<List<InstalledApp>?>(null) }
    LaunchedEffect(showInstalledPicker) {
        if (showInstalledPicker) {
            apps = withContext(Dispatchers.IO) { installedApps(context.packageManager, context.packageName) }
        }
    }
    val symFilter by viewModel.symbolFilter.collectAsState()
    var showBinaryDialog by remember { mutableStateOf(false) }
    var showMcpDialog by remember { mutableStateOf(false) }
    var showLicenses by remember { mutableStateOf(false) }
    var showPatchHistory by remember { mutableStateOf(false) }
    var showExport by remember { mutableStateOf(false) }
    var showAppearance by rememberSaveable { mutableStateOf(false) }
    val journalRows by viewModel.journalRows.collectAsState()
    var showSettings by remember { mutableStateOf(false) }
    var mcpRunning by remember { mutableStateOf(false) }
    var settingsTab by remember { mutableIntStateOf(0) }
    val updateChecker = viewModel.updateChecker
    val updateState by updateChecker.state.collectAsState()
    val updateSettings = remember { UpdateSettings(context) }
    fun readNotify() = UpdateNotifyUi(
        enabled = updateSettings.notify,
        interval = updateSettings.interval,
        blocked = updateSettings.notify && !UpdateNotification.canPost(context),
        lastCheck = updateSettings.lastCheck
    )
    var notifyUi by remember { mutableStateOf(readNotify()) }
    val updateInstaller = viewModel.updateInstaller
    val installState by updateInstaller.state.collectAsState()
    // A permission or notification switch changed in Android's settings shows on return.
    androidx.lifecycle.compose.LifecycleResumeEffect(Unit) {
        notifyUi = readNotify()
        updateInstaller.refreshPermission()
        onPauseOrDispose { }
    }
    // What the user saw for themselves needs no notification later.
    LaunchedEffect(updateState) {
        val shown = (updateState as? UpdateCheckState.Available)?.release?.version ?: return@LaunchedEffect
        val seen = updateSettings.announced
        if (seen == null || AppUpdateChecker.isNewerVersion(shown, seen)) updateSettings.announced = shown
    }
    fun setNotify(on: Boolean) {
        updateSettings.notify = on
        UpdateSchedule.apply(context, updateSettings)
        if (on) UpdateNotification.ensureChannel(context)
        notifyUi = readNotify()
    }
    val updateNotifyPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            setNotify(true)
        } else {
            Messages.show("Without the notification permission ELFTrace cannot tell you about updates")
            notifyUi = readNotify()
        }
    }
    val updatesRequested by viewModel.updatesRequested.collectAsState()
    LaunchedEffect(updatesRequested) {
        if (!updatesRequested) return@LaunchedEffect
        settingsTab = 1
        showSettings = true
        viewModel.checkForUpdate()
        viewModel.updatesRequested.value = false
    }

    // Opens a URI handed over by the document picker or another app's
    // VIEW/SEND intent: probe the magic bytes, cache a copy as needed and route
    // the file to the ViewModel. Shared and picked files take the same path.
    suspend fun importUri(selectedUri: Uri, fallbackName: String = "target.so") {
        withContext(Dispatchers.Main) { isScanningApk = true }

        val fileName = InputCache.displayName(context, selectedUri, fallbackName)
        val header = InputCache.peek(context, selectedUri)

        when (InputCache.classify(fileName, header)) {
            InputCache.Kind.HERMES -> {
                // .hbc / index.android.bundle (or any file with the Hermes
                // magic): copy into the cache and open.
                try {
                    val tempFile = InputCache.storeUri(context, selectedUri, fileName)
                    withContext(Dispatchers.Main) {
                        isScanningApk = false
                        viewModel.setApkSource(null)
                        viewModel.loadHermes(tempFile.absolutePath, fileName)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        isScanningApk = false
                        Messages.show("Failed to load bundle: ${e.message}")
                    }
                }
            }
            InputCache.Kind.ELF -> {
                // .so: copy into the cache.
                try {
                    val tempFile = InputCache.storeUri(context, selectedUri, fileName)
                    withContext(Dispatchers.Main) {
                        isScanningApk = false
                        // A standalone library is no longer the APK's code.
                        viewModel.setApkSource(null)
                        viewModel.loadElf(tempFile.absolutePath, fileName)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        isScanningApk = false
                        Messages.show("Failed to load ELF: ${e.message}")
                    }
                }
            }
            InputCache.Kind.ZIP -> {
                // APK / XAPK / ZIP: stream-scan the .so entries instead of
                // copying the archive, so 1 GB+ APKs stay cheap.
                val soList = mutableListOf<ApkSoEntry>()
                try {
                    context.contentResolver.openInputStream(selectedUri)?.use { stream ->
                        val zip = ZipInputStream(stream)
                        var entry = zip.nextEntry
                        while (entry != null) {
                            if (!entry.isDirectory) {
                                val name = entry.name
                                if (name.endsWith(".so", ignoreCase = true) ||
                                    name.endsWith(".hbc", ignoreCase = true) ||
                                    name.endsWith(".bundle", ignoreCase = true)
                                ) {
                                    soList.add(ApkSoEntry(name, entry.size.coerceAtLeast(0)))
                                } else if (name.endsWith(".apk", ignoreCase = true)) {
                                    // Split APK nested inside an .xapk bundle.
                                    try {
                                        val nestedZip = ZipInputStream(zip)
                                        var nestedEntry = nestedZip.nextEntry
                                        while (nestedEntry != null) {
                                            if (!nestedEntry.isDirectory &&
                                                (
                                                    nestedEntry.name.endsWith(".so", ignoreCase = true) ||
                                                        nestedEntry.name.endsWith(".hbc", ignoreCase = true) ||
                                                        nestedEntry.name.endsWith(".bundle", ignoreCase = true)
                                                    )
                                            ) {
                                                val compositeName = "$name!/${nestedEntry.name}"
                                                soList.add(ApkSoEntry(compositeName, nestedEntry.size.coerceAtLeast(0)))
                                            }
                                            nestedEntry = nestedZip.nextEntry
                                        }
                                    } catch (_: Exception) {}
                                }
                            }
                            entry = zip.nextEntry
                        }
                    }
                } catch (_: Exception) {}

                withContext(Dispatchers.Main) {
                    isScanningApk = false
                    // Keep the package for Native Links even when it ships
                    // no libraries: the DEX side is still worth reading.
                    viewModel.setApkSource(ApkSource(label = fileName, uri = selectedUri.toString()))
                    if (soList.isNotEmpty()) {
                        apkSoList = soList.sortedByDescending { it.size }
                        showApkPicker = true
                    } else {
                        // Nothing to pick, but the bytecode is worth reading.
                        apkSoList = emptyList()
                        viewModel.packageBrowser.open()
                    }
                }
            }
            InputCache.Kind.OTHER -> {
                // Anything else: load it directly.
                try {
                    val tempFile = InputCache.storeUri(context, selectedUri, fileName)
                    withContext(Dispatchers.Main) {
                        isScanningApk = false
                        viewModel.setApkSource(null)
                        viewModel.loadElf(tempFile.absolutePath, fileName)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        isScanningApk = false
                        Messages.show("Failed to read file: ${e.message}")
                    }
                }
            }
        }
    }

    // A file shared from another app (ACTION_VIEW / ACTION_SEND) is queued in
    // the ViewModel; import it once Files is on screen. Cancellation (rotation
    // or leaving the screen) keeps it queued for the next composition.
    LaunchedEffect(incomingFile?.id) {
        val incoming = incomingFile ?: return@LaunchedEffect
        try {
            withContext(Dispatchers.IO) { importUri(incoming.uri, incoming.fallbackName) }
            viewModel.clearIncomingFile(incoming)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            viewModel.clearIncomingFile(incoming)
            Messages.show("Failed to open shared file: ${e.message}")
        }
    }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let { selectedUri ->
            coroutineScope.launch(Dispatchers.IO) { importUri(selectedUri) }
        }
    }

    OnKeyCommand(viewModel.keyCommands, KeyCommand.OpenFile) { filePicker.launch(arrayOf("*/*")) }
    val windowLayout = rememberWindowLayout()
    // Landscape is wide and short: keep the file list at a readable measure
    // instead of stretching every card to the edges.
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg),
        contentAlignment = Alignment.TopCenter
    ) {
        // The Files screen is built as three sections: the banner, the file cards
        // and the symbol list. Portrait stacks them in one column; landscape puts
        // the first two in a left inspector column beside the list, the way a
        // desktop binary tool arranges the same information.
        val openSettings = {
            mcpRunning = McpServer.isRunning()
            settingsTab = 0
            notifyUi = readNotify()
            showSettings = true
        }
        val uriHandler = LocalUriHandler.current
        val openHelp = {
            val topic = when {
                hermesSummary != null -> GuideTopic.Bundle
                elfInfo != null -> GuideTopic.Library
                apkSource != null -> GuideTopic.Package
                else -> GuideTopic.Contents
            }
            openSafeLink(
                url = AppLinks.guide(BuildConfig.VERSION_NAME, topic),
                openUri = uriHandler::openUri,
                onRejected = { Messages.show("This link cannot be opened") },
                onFailed = { Messages.show("No app can open links") }
            )
        }
        val headerCard: @Composable () -> Unit = {
            Box(Modifier.fillMaxWidth()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = colors.surface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    // With large text or long names the buttons go under the title.
                    FlowRow(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        itemVerticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = buildAnnotatedString {
                                    withStyle(SpanStyle(color = colors.primary)) { append("ELF") }
                                    withStyle(SpanStyle(color = colors.textPrimary)) { append("Trace") }
                                },
                                fontFamily = FontFamily.Monospace,
                                fontSize = 20.sp,
                                lineHeight = 22.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 0.2.sp,
                                maxLines = 1,
                                softWrap = false
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = tr("Bytecode & ELF"),
                                fontFamily = FontFamily.Monospace,
                                fontSize = SmallText,
                                lineHeight = 11.sp,
                                color = colors.textSecondary,
                                letterSpacing = 0.4.sp,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        // Asks for one line's width, so that it moves below the title before
                        // it wraps itself.
                        FlowRow(
                            modifier = Modifier.width(IntrinsicSize.Max),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                            itemVerticalAlignment = Alignment.CenterVertically
                        ) {
                            IconButton(onClick = openHelp, modifier = Modifier.touchIconSize()) {
                                Icon(
                                    Icons.AutoMirrored.Filled.HelpOutline,
                                    contentDescription = tr("Help"),
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            IconButton(onClick = openSettings, modifier = Modifier.touchIconSize()) {
                                Icon(
                                    Icons.Default.Settings,
                                    contentDescription = tr("Settings"),
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            Spacer(Modifier.width(4.dp))
                            OutlinedButton(
                                onClick = {
                                    showInstalledPicker = true
                                },
                                shape = RoundedCornerShape(8.dp),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                                modifier = Modifier.height(scaledHeight(rowHeight(tall = 48.dp, compact = 36.dp)))
                            ) {
                                Text(
                                    text = tr("Apps"),
                                    color = colors.textPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                            Spacer(Modifier.width(6.dp))
                            Button(
                                onClick = { filePicker.launch(arrayOf("*/*")) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.primary,
                                    contentColor = colors.onPrimary
                                ),
                                shape = RoundedCornerShape(8.dp),
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 4.dp),
                                modifier = Modifier.height(scaledHeight(rowHeight(tall = 48.dp, compact = 36.dp)))
                            ) {
                                Icon(Icons.Default.FileOpen, contentDescription = null, tint = colors.onPrimary, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = tr("Open"),
                                    color = colors.onPrimary,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                    }
                }
            }
        }

        val filePane: @Composable () -> Unit = {
            Spacer(Modifier.height(8.dp))

            // Recents are a landing shortcut, not a section: they sit above the open
            // file only when nothing is open, and they carry no card, so the file bar
            // and the symbol list start at the top of the screen.
            if (recentSessions.isNotEmpty() && elfInfo == null && hermesSummary == null) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Eyebrow("RECENT", Modifier.weight(1f))
                        DialogTextButton("Manage", onClick = viewModel.recentFiles::show)
                    }
                    // One scrollable line of chips instead of a full row per
                    // session: the section keeps a fixed height no matter how
                    // many there are: the pinned files and the last few others.
                    LazyRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        items(recentSessions, key = { it.fileKey }) { session ->
                            Surface(
                                shape = RoundedCornerShape(50),
                                color = colors.card,
                                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .clickable { openRecent(session) }
                            ) {
                                Text(
                                    text = session.title,
                                    fontSize = 11.sp,
                                    color = colors.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                                )
                            }
                        }
                    }
                }

                Spacer(Modifier.height(8.dp))
            }

            if (showBookmarksDialog) {
                // Same shape as the other sheets: fixed title and footer, the list
                // owns the middle and scrolls, and the card never exceeds the cap.
                Dialog(onDismissRequest = { showBookmarksDialog = false }) {
                    BoxWithConstraints {
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = colors.surface,
                            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = dialogMaxHeight(maxHeight))
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    tr("Bookmarks"),
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = colors.textPrimary,
                                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp)
                                )
                                if (bookmarks.isEmpty()) {
                                    Text(
                                        "No bookmarks yet. Open a function and tap the star in the Code header.",
                                        fontSize = 12.sp,
                                        color = colors.textSecondary,
                                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
                                    )
                                } else {
                                    Column(
                                        modifier = Modifier
                                            .weight(1f, fill = false)
                                            .verticalScroll(rememberScrollState())
                                            .padding(horizontal = 16.dp, vertical = 2.dp)
                                    ) {
                                        bookmarks.forEach { bookmark ->
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clickable(onClickLabel = tr("Open bookmark")) {
                                                        showBookmarksDialog = false
                                                        viewModel.showCode()
                                                        viewModel.selectFunction(bookmark.address, bookmark.name)
                                                    }
                                                    .heightIn(min = rowHeight())
                                                    .padding(vertical = 7.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(
                                                        text = bookmark.name,
                                                        fontSize = 12.sp,
                                                        color = colors.primary,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                    Text(
                                                        text = "0x%08X".format(bookmark.address),
                                                        fontSize = SmallText,
                                                        fontFamily = LocalCodeFontFamily.current,
                                                        color = colors.address
                                                    )
                                                    if (bookmark.note.isNotEmpty()) {
                                                        Text(
                                                            text = bookmark.note,
                                                            fontSize = 11.5.sp,
                                                            lineHeight = 15.sp,
                                                            color = colors.textPrimary,
                                                            maxLines = 3,
                                                            overflow = TextOverflow.Ellipsis
                                                        )
                                                    }
                                                }
                                                IconButton(
                                                    onClick = {
                                                        showBookmarksDialog = false
                                                        askedBookmark = CodeName(bookmark.address, bookmark.name)
                                                    },
                                                    modifier = Modifier.touchIconSize()
                                                ) {
                                                    Icon(
                                                        Icons.Default.Edit,
                                                        contentDescription = "Note or name of ${bookmark.name}",
                                                        tint = colors.textSecondary,
                                                        modifier = Modifier.size(14.dp)
                                                    )
                                                }
                                                IconButton(
                                                    onClick = { viewModel.removeBookmark(bookmark.id) },
                                                    modifier = Modifier.touchIconSize()
                                                ) {
                                                    Icon(
                                                        Icons.Default.Close,
                                                        contentDescription = tr("Remove bookmark"),
                                                        tint = colors.textSecondary,
                                                        modifier = Modifier.size(13.dp)
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                                    horizontalArrangement = Arrangement.End
                                ) {
                                    DialogCloseButton(onClick = { showBookmarksDialog = false })
                                }
                            }
                        }
                    }
                }
            }

            if (elfInfo != null) {
                val info = elfInfo!!
                val archName = archLabel(info.e_machine)
                val depCount = plural(info.libraries.size, "dep")
                val symCount = plural(info.syms.size, "sym")
                // One compact bar for the loaded file. Tapping it opens the layout
                // sheet that holds dependencies, segments, sections and the header
                // facts; the occasional actions sit under ⋮ so the bar costs 44 dp
                // instead of a card and the symbol list below keeps the height.
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.surface)
                        .clickable(role = Role.Button, onClickLabel = "Open binary layout") {
                            showBinaryDialog = true
                        }
                        .heightIn(min = rowHeight())
                        .padding(start = 12.dp, end = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = currentFileName.ifEmpty { tr("ELF Header Metadata") },
                            fontFamily = LocalCodeFontFamily.current,
                            color = colors.textPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "$archName   $depCount   $symCount",
                            fontFamily = LocalCodeFontFamily.current,
                            color = colors.textSecondary,
                            fontSize = SmallText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    OverflowMenu(
                        contentDescription = "Binary actions",
                        actions = listOfNotNull(
                            OverflowAction("Bookmarks") { showBookmarksDialog = true },
                            OverflowAction("Patch history") {
                                viewModel.refreshJournal()
                                showPatchHistory = true
                            },
                            OverflowAction("Export") { showExport = true },
                            OverflowAction("Recent Files", onClick = viewModel.recentFiles::show),
                            OverflowAction("Share") {
                                shareDocument(
                                    context,
                                    viewModel.currentDocumentPath(),
                                    currentFileName.ifEmpty { "target.so" }
                                )
                            },
                            origin?.let { from -> OverflowAction("Rebuild App") { viewModel.rebuilder.show(from) } }
                        )
                    )
                }
            } else if (hermesSummary != null) {
                val summary = hermesSummary!!
                val funcs = plural(summary.functionCount, "func")
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.surface)
                        .heightIn(min = rowHeight())
                        .padding(start = 12.dp, end = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = summary.file.ifEmpty { currentFileName },
                            fontFamily = LocalCodeFontFamily.current,
                            color = colors.textPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "HBC v${summary.version}   $funcs   " +
                                (
                                    when {
                                        summary.patches == 1 -> "1 patch"
                                        summary.patches > 1 -> "${summary.patches} patches"
                                        else -> "unpatched"
                                    }
                                    ),
                            fontFamily = LocalCodeFontFamily.current,
                            color = colors.textSecondary,
                            fontSize = SmallText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    OverflowMenu(
                        contentDescription = "Bundle actions",
                        actions = listOfNotNull(
                            OverflowAction("Export .bundle") {
                                viewModel.exportHermesBundle(context) { outcome ->
                                    when (outcome) {
                                        is ELFTraceViewModel.SaveOutcome.Public ->
                                            Messages.show("Saved to ${outcome.path}")
                                        ELFTraceViewModel.SaveOutcome.Failed ->
                                            Messages.show("Failed to export bundle")
                                    }
                                }
                            },
                            OverflowAction("Recent Files", onClick = viewModel.recentFiles::show),
                            OverflowAction("Share") {
                                shareDocument(
                                    context,
                                    viewModel.currentDocumentPath(),
                                    summary.file.ifEmpty { currentFileName.ifEmpty { "bundle.hbc" } }
                                )
                            },
                            origin?.let { from -> OverflowAction("Rebuild App") { viewModel.rebuilder.show(from) } },
                            OverflowAction("Close Bundle") { viewModel.closeHermes() }
                        )
                    )
                }
            }
        }

        val symbolsPane: @Composable () -> Unit = {
            if (elfInfo != null) {
                val info = elfInfo!!
                Column(Modifier.fillMaxWidth()) {
                    if (!windowLayout.isShort) SuggestionRow(viewModel, info)
                    Spacer(Modifier.height(8.dp))

                    var showSearch by remember { mutableStateOf(false) }
                    // Counts requests, so asking again focuses the open field again.
                    var searchFocus by remember { mutableIntStateOf(0) }
                    OnKeyCommand(viewModel.keyCommands, KeyCommand.SearchFunctions) {
                        showSearch = true
                        searchFocus++
                    }

                    // Filter chips with the search toggle at the right. The strip scrolls
                    // sideways on a narrow phone so the last chip is never clipped by the
                    // search button.
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            listOf(
                                "all" to "All",
                                "funcs" to "Functions",
                                "jni" to "JNI",
                                "ida" to "IDA View"
                            ).forEach { (key, label) ->
                                ChoiceChip(
                                    label = label,
                                    selected = symFilter == key,
                                    onClick = { viewModel.symbolFilter.value = key }
                                )
                            }
                        }
                        IconButton(onClick = {
                            showSearch = !showSearch
                            if (showSearch) searchFocus++ else search.clearText()
                        }, modifier = Modifier.touchIconSize()) {
                            Icon(
                                if (showSearch) Icons.Default.Close else Icons.Default.Search,
                                contentDescription = if (showSearch) "Close Search" else "Search",
                                tint = colors.primary,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }

                    Spacer(Modifier.height(4.dp))

                    AnimatedVisibility(visible = showSearch) {
                        val requester = remember { FocusRequester() }
                        FocusSearch(requester, search, searchFocus)
                        FilterField(search, "Search Symbol or Address", Modifier.focusRequester(requester))
                    }

                    Spacer(Modifier.height(4.dp))

                    if (symFilter == "ida") {
                        IdaViewPane(viewModel, searchQuery)
                    } else {
                        val filteredSyms = remember(searchQuery, symFilter, info.syms) {
                            val cleanHex = hexQueryOf(searchQuery)
                            info.syms.filter { sym ->
                                val matchesTab = when (symFilter) {
                                    "funcs" -> sym.value != 0L && info.isExecutable(sym.value)
                                    "jni" -> sym.isJni
                                    else -> true
                                }
                                val matchesQuery = searchQuery.isBlank() ||
                                    sym.displayName.contains(searchQuery, ignoreCase = true) ||
                                    (cleanHex != null && addressHex(sym.value).contains(cleanHex, ignoreCase = true))
                                matchesTab && matchesQuery
                            }.distinctBy { it.value }
                        }

                        val picked = remember(openFile) { RowSelection<Long>() }
                        val modifiers = LocalWindowInfo.current.keyboardModifiers
                        val clipboard = LocalClipboardManager.current
                        val copyPicked = {
                            val rows = info.syms.filter { it.value in picked }.distinctBy { it.value }
                            copyText(
                                context, clipboard,
                                rows.joinToString("\n") { "0x${"%08X".format(it.value)}  ${it.displayName}" },
                                "Copied ${plural(rows.size, "function")}"
                            )
                            picked.clear()
                        }
                        OnKeyCommand(viewModel.keyCommands, KeyCommand.Copy, enabled = picked.active, action = copyPicked)
                        SelectionBar(picked, Modifier.padding(bottom = 4.dp)) {
                            SelectionAction("Bookmark") {
                                val rows = info.syms.filter { it.value in picked }.distinctBy { it.value }
                                viewModel.addBookmarks(rows.map { it.value to it.displayName }) { added ->
                                    Messages.show("Added ${plural(added, "bookmark")}")
                                }
                                picked.clear()
                            }
                            SelectionAction("Copy", copyPicked)
                        }

                        // Symbol list.
                        LazyColumn(
                            modifier = if (windowLayout.isShort) {
                                Modifier.fillMaxWidth().height(280.dp)
                            } else {
                                Modifier.fillMaxSize()
                            },
                            flingBehavior = rememberMomentumFlingBehavior(),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            itemsIndexed(
                                items = filteredSyms,
                                // The address is the identity: it is unique in an image, so a
                                // row keeps its state and its slot when the filter changes.
                                key = { _, sym -> sym.value },
                                contentType = { _, _ -> "symbol_item" }
                            ) { _, sym ->
                                FlatRow(
                                    onClick = {
                                        picked.click(sym.value, modifiers, order = { filteredSyms.map { it.value } }) {
                                            viewModel.selectFunction(sym.value, sym.displayName)
                                            viewModel.codeSubTab.value = 0
                                            viewModel.showCode()
                                        }
                                    },
                                    onClickLabel = if (picked.active) "Select ${sym.displayName}" else "Open ${sym.displayName}",
                                    onLongClick = { picked.toggle(sym.value) },
                                    onLongClickLabel = "Select",
                                    selected = sym.value in picked
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = sym.displayName,
                                            color = if (sym.isJni) colors.primary else colors.textPrimary,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = 12.sp,
                                            fontWeight = if (sym.isJni) FontWeight.SemiBold else FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Spacer(Modifier.height(2.dp))
                                        // Fixed gap, not a dot: the column keeps its width when
                                        // the THUMB chip appears, so the sizes stay in line.
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(
                                                text = "0x${"%08X".format(sym.value)}",
                                                color = colors.address,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontSize = SmallText,
                                                maxLines = 1
                                            )
                                            Spacer(Modifier.width(10.dp))
                                            Text(
                                                text = "${sym.size} B",
                                                color = colors.textSecondary,
                                                fontFamily = LocalCodeFontFamily.current,
                                                fontSize = SmallText,
                                                maxLines = 1
                                            )
                                        }
                                    }
                                    if (info.e_machine == 40 && sym.thumb) {
                                        Spacer(Modifier.width(10.dp))
                                        MetaChip("THUMB")
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (hermesSummary != null) {
                HermesFunctionList(viewModel)
            }
        }

        if (packageState.open) {
            BackHandler { viewModel.packageBrowser.back() }
            val browser = viewModel.packageBrowser
            PackageScreen(
                state = packageState,
                opening = nativeLinkOpening,
                actions = remember(viewModel) {
                    PackageActions(
                        back = { browser.back() },
                        selectTab = browser::selectTab,
                        openClass = browser::openClass,
                        openMethod = browser::openMethod,
                        openNative = { descriptor, method ->
                            viewModel.openNativeMethod(descriptor, method.name, method.signature)
                        },
                        openLibrary = { viewModel.openPackageEntry(it.apkPath, it.name) },
                        showNativeLinks = { viewModel.tools.open(Tool.NativeLinks) },
                        filterClasses = browser::setClassFilter,
                        filterStrings = browser::setStringFilter,
                        filterResources = browser::setResourceFilter,
                        chooseResourceType = browser::setResourceType,
                        findUses = browser::findUses,
                        loadMore = browser::loadMore,
                        retry = browser::retry,
                        previewEdit = browser::previewEdit,
                        keepEdit = browser::keepEdit,
                        cancelEdit = browser::cancelEdit,
                        removeEdit = browser::removeEdit,
                        rebuild = { viewModel.rebuildPackage() }
                    )
                }
            )
        } else if (elfInfo == null && hermesSummary == null && apkSource == null) {
            val lastPlace by viewModel.lastPlace.collectAsState()
            val last = recentFiles.files.firstOrNull { it.hasCopy && it.session.fileKey == lastPlace?.fileKey }
            StartPane(
                version = BuildConfig.VERSION_NAME,
                recent = recentFiles.rows,
                resume = last?.let { Resumable(it.session.title, lastPlace?.name.orEmpty()) },
                // A file on its way from another app is what the user came for.
                greet = !viewModel.greeted && incomingFile == null,
                scene = !windowLayout.isShort,
                actions = StartActions(
                    apps = { showInstalledPicker = true },
                    file = { filePicker.launch(arrayOf("*/*")) },
                    server = { showMcpDialog = true },
                    settings = openSettings,
                    help = openHelp,
                    resume = {
                        last?.let { file ->
                            viewModel.resume(file.session) { ok -> if (!ok) Messages.show(COPY_GONE) }
                        }
                    },
                    open = openRecent,
                    manage = viewModel.recentFiles::show,
                    greeted = { viewModel.greeted = true }
                )
            )
        } else {
            // One column, at a readable measure. When the window is short — a rotated
            // phone — the column scrolls and the symbol list is capped, so the file
            // card can never be clipped by the bottom bar again.
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 12.dp, vertical = 6.dp)
                    .then(
                        if (windowLayout.isShort) {
                            Modifier.verticalScroll(rememberScrollState())
                        } else {
                            Modifier
                        }
                    )
            ) {
                headerCard()
                if (apkSource != null) {
                    Spacer(Modifier.height(8.dp))
                    PackageBar(
                        state = packageState,
                        onOpen = { viewModel.packageBrowser.open() },
                        actions = listOfNotNull(
                            if (apkSoList.isEmpty()) {
                                null
                            } else {
                                OverflowAction("Libraries") { showApkPicker = true }
                            },
                            OverflowAction("Native Links") { viewModel.tools.open(Tool.NativeLinks) },
                            OverflowAction("Rebuild App") { viewModel.rebuildPackage() },
                            OverflowAction("Close Package") { viewModel.setApkSource(null) }
                        )
                    )
                }
                filePane()
                symbolsPane()
            }
        }

        // Shown while an APK is scanned or a .so extracted.
        if (isScanningApk || isExtractingSo) {
            Dialog(onDismissRequest = {}) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.padding(16.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(20.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(24.dp),
                            color = colors.primary,
                            strokeWidth = 2.5.dp
                        )
                        Spacer(Modifier.width(16.dp))
                        Text(
                            text = if (isScanningApk) "Inspecting APK libraries" else "Extracting native library",
                            color = colors.textPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }
        }

        RebuildSheet(viewModel.rebuilder)

        // Pick a native library found in the APK.
        if (showApkPicker && apkSoList.isNotEmpty()) {
            Dialog(onDismissRequest = { showApkPicker = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text(tr("Select Library or Bundle from APK"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
                        Spacer(Modifier.height(8.dp))
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                            flingBehavior = rememberMomentumFlingBehavior(),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            items(apkSoList) { entry ->
                                val simpleName = entry.entryName.substringAfterLast('/')
                                val sizeMb = "%.1f MB".format(entry.size / (1024.0 * 1024.0))
                                Card(
                                    colors = CardDefaults.cardColors(containerColor = colors.card),
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable {
                                            showApkPicker = false
                                            isExtractingSo = true
                                            viewModel.openPackageEntry(entry.apkPath, entry.entryName) { isExtractingSo = false }
                                        }
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(simpleName, color = colors.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                            Text(entry.entryName, color = colors.textSecondary, fontSize = SmallText, maxLines = 1)
                                        }
                                        Text(sizeMb, color = colors.address, fontFamily = LocalCodeFontFamily.current, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                }
                            }
                        }
                        DialogFooter {
                            DialogSecondaryButton(label = "Cancel", onClick = { showApkPicker = false })
                            if (apkSource != null) {
                                Spacer(Modifier.width(8.dp))
                                DialogPrimaryButton(
                                    label = "Open Package",
                                    onClick = {
                                        showApkPicker = false
                                        viewModel.packageBrowser.open()
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }

        // Installed apps: scan the app's APKs for native libraries.
        if (showInstalledPicker) {
            Dialog(onDismissRequest = { showInstalledPicker = false }) {
                InstalledAppsCard(apps, onCancel = { showInstalledPicker = false }, onOpen = { app ->
                    showInstalledPicker = false
                    coroutineScope.launch(Dispatchers.IO) {
                        withContext(Dispatchers.Main) { isScanningApk = true }
                        val soList = mutableListOf<ApkSoEntry>()
                        try {
                            for (apkPath in app.apkPaths) {
                                java.util.zip.ZipFile(apkPath).use { zip ->
                                    val entries = zip.entries()
                                    while (entries.hasMoreElements()) {
                                        val entry = entries.nextElement()
                                        if (!entry.isDirectory &&
                                            (
                                                entry.name.endsWith(".so", ignoreCase = true) ||
                                                    entry.name.endsWith(".hbc", ignoreCase = true) ||
                                                    entry.name.endsWith(".bundle", ignoreCase = true)
                                                )
                                        ) {
                                            soList.add(ApkSoEntry(entry.name, entry.size.coerceAtLeast(0), apkPath))
                                        }
                                    }
                                }
                            }
                        } catch (_: Exception) {}
                        withContext(Dispatchers.Main) {
                            isScanningApk = false
                            viewModel.setApkSource(ApkSource(label = app.label, paths = app.apkPaths, packageName = app.pkg))
                            if (soList.isNotEmpty()) {
                                apkSoList = soList.sortedByDescending { it.size }
                                showApkPicker = true
                            } else {
                                apkSoList = emptyList()
                                viewModel.packageBrowser.open()
                            }
                        }
                    }
                })
            }
        }

        RecentFilesDialog(recentFiles, viewModel.recentFiles, openRecent, onCarryOver = viewModel.carryOver::start)
        val carryState by viewModel.carryOver.state.collectAsState()
        CarryOverDialog(carryState, viewModel.carryOver)

        // Dependencies, segments and sections, opened from the file card's single row.
        if (showBinaryDialog && elfInfo != null) {
            val info = elfInfo!!
            var binaryTab by remember { mutableIntStateOf(0) }
            Dialog(onDismissRequest = { showBinaryDialog = false }) {
                BoxWithConstraints {
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = colors.surface,
                        border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = dialogMaxHeight(maxHeight))
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(
                                    start = 16.dp,
                                    end = 16.dp,
                                    top = 16.dp
                                )
                            ) {
                                Text(
                                    text = tr("Binary Layout"),
                                    color = colors.primary,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold, modifier = Modifier.heading()
                                )
                                Spacer(Modifier.height(10.dp))
                                BinaryTabRow(
                                    tabs = listOf(
                                        "Deps" to info.libraries.size.takeIf { it > 0 },
                                        "Segments" to info.segments.size,
                                        "Sections" to info.sections.size
                                    ),
                                    selected = binaryTab,
                                    onSelect = { binaryTab = it }
                                )
                                Spacer(Modifier.height(10.dp))
                            }
                            val layoutScroll = rememberScrollState()
                            Box(modifier = Modifier.weight(1f, fill = false)) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .verticalScroll(layoutScroll)
                                        .padding(horizontal = 16.dp, vertical = 2.dp)
                                ) {
                                    when (binaryTab) {
                                        0 -> {
                                            val meta = listOf(
                                                "ARCHITECTURE" to (
                                                    archLabel(info.e_machine) +
                                                        "    " + if (info.is_64) "64-bit" else "32-bit"
                                                    ),
                                                "ENTRYPOINT" to "0x" + "%08X".format(info.entry),
                                                "SONAME" to info.soname.ifEmpty { "—" },
                                                "INTERPRETER" to (info.interpreter ?: "none (no PT_INTERP)")
                                            )
                                            meta.forEach { (label, value) ->
                                                MetadataRow(label, value)
                                            }
                                            if (info.libraries.isEmpty()) {
                                                Text(
                                                    "Statically linked — no shared dependencies.",
                                                    fontSize = 11.5.sp,
                                                    color = colors.textSecondary,
                                                    modifier = Modifier.padding(vertical = 12.dp)
                                                )
                                            } else {
                                                info.libraries.forEach { lib ->
                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
                                                            .padding(vertical = 9.dp),
                                                        verticalAlignment = Alignment.CenterVertically
                                                    ) {
                                                        Text(
                                                            text = lib,
                                                            fontFamily = LocalCodeFontFamily.current,
                                                            fontSize = 12.sp,
                                                            color = colors.textPrimary,
                                                            maxLines = 2,
                                                            overflow = TextOverflow.Ellipsis,
                                                            modifier = Modifier.weight(1f)
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                        1 -> info.segments.forEach { seg ->
                                            val isExec = seg.flags.contains("X")
                                            val target = when {
                                                seg.vaddr > 0L -> seg.vaddr
                                                isExec && info.entry > 0L -> info.entry
                                                else -> seg.offset
                                            }
                                            LayoutRow(
                                                name = seg.p_type,
                                                offset = "0x" + seg.vaddr.toString(16),
                                                size = "0x" + seg.filesz.toString(16) + " B",
                                                flags = seg.flags,
                                                isExec = isExec,
                                                onClickLabel = if (isExec) "Open segment code" else "Open segment bytes",
                                                onClick = if (target > 0L) {
                                                    {
                                                        showBinaryDialog = false
                                                        viewModel.selectFunction(target, seg.p_type)
                                                        viewModel.codeSubTab.value = if (isExec) 0 else 3
                                                        viewModel.showCode()
                                                    }
                                                } else {
                                                    null
                                                }
                                            )
                                        }
                                        else -> info.sections.forEach { sec ->
                                            val isExec = sec.flags.contains("X")
                                            val vaddr = sec.vaddr
                                            LayoutRow(
                                                name = sec.name.ifEmpty { "<unnamed>" },
                                                offset = "0x" + vaddr.toString(16),
                                                size = "0x" + sec.size.toString(16) + " B",
                                                flags = sec.flags,
                                                isExec = isExec,
                                                onClickLabel = "Open section",
                                                onClick = if (vaddr > 0L) {
                                                    {
                                                        showBinaryDialog = false
                                                        viewModel.selectFunction(vaddr, sec.name.ifEmpty { "section" })
                                                        viewModel.codeSubTab.value = if (isExec) 0 else 3
                                                        viewModel.showCode()
                                                    }
                                                } else {
                                                    null
                                                }
                                            )
                                        }
                                    }
                                }
                            }
                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                                horizontalArrangement = Arrangement.End
                            ) {
                                DialogCloseButton(onClick = { showBinaryDialog = false })
                            }
                        }
                    }
                }
            }
        }

        AppearanceHost(viewModel, showAppearance, onDismiss = { showAppearance = false })

        if (showSettings) {
            SettingsDialog(
                versionName = BuildConfig.VERSION_NAME,
                versionCode = BuildConfig.VERSION_CODE,
                isDark = isDark,
                mcpRunning = mcpRunning,
                updateState = updateState,
                onDismiss = { showSettings = false },
                onToggleTheme = viewModel::toggleTheme,
                onOpenAppearance = {
                    showSettings = false
                    showAppearance = true
                },
                onOpenMcp = {
                    showSettings = false
                    showMcpDialog = true
                },
                onOpenLicenses = {
                    showSettings = false
                    showLicenses = true
                },
                onCheckForUpdates = {
                    viewModel.checkForUpdate()
                },
                initialTab = settingsTab,
                notify = notifyUi,
                install = installState,
                updateActions = UpdateActions(
                    onSetNotify = { on ->
                        if (on &&
                            android.os.Build.VERSION.SDK_INT >= 33 &&
                            context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
                            android.content.pm.PackageManager.PERMISSION_GRANTED
                        ) {
                            updateNotifyPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                        } else {
                            setNotify(on)
                        }
                    },
                    onSetInterval = { interval ->
                        updateSettings.interval = interval
                        UpdateSchedule.apply(context, updateSettings)
                        notifyUi = readNotify()
                    },
                    onOpenNotificationSettings = {
                        runCatching { context.startActivity(UpdateNotification.settingsIntent(context)) }
                    },
                    onInstall = updateInstaller::start,
                    onCancelInstall = updateInstaller::cancel,
                    onAskAgain = updateInstaller::askAgain,
                    onAllowInstalls = {
                        runCatching { updateInstaller.allowInstalls() }.onFailure {
                            Messages.show("Android has no setting for this")
                        }
                    }
                )
            )
        }

        if (showLicenses) {
            io.elftrace.app.ui.components.LicensesDialog(onDismiss = { showLicenses = false })
        }

        if (showPatchHistory) {
            PatchHistoryDialog(
                rows = journalRows,
                onDismiss = { showPatchHistory = false },
                onOpenAddress = { addr ->
                    showPatchHistory = false
                    viewModel.selectFunction(addr, "")
                    viewModel.codeSubTab.value = 0
                    viewModel.navigateTo(io.elftrace.app.viewmodel.Screen.Code)
                },
                onExport = {
                    val md = buildString {
                        appendLine("# ELFTrace patch history")
                        appendLine()
                        appendLine("Target: ${viewModel.currentFileName.value}")
                        appendLine()
                        journalRows.asReversed().forEach { row ->
                            appendLine(
                                "- 0x%08X · %s · before %s → after %s".format(
                                    row.address, row.kind,
                                    row.original.joinToString(" ") { "%02x".format(it) },
                                    row.patched.joinToString(" ") { "%02x".format(it) }
                                )
                            )
                        }
                    }
                    try {
                        val path = io.elftrace.app.core.BinaryExport.toDownloads(
                            context,
                            "elftrace_patch_history_${System.currentTimeMillis()}.md",
                            md.toByteArray()
                        )
                        Messages.show("Saved to $path")
                    } catch (e: Exception) {
                        Messages.show("Could not save report: ${e.message}")
                    }
                }
            )
        }
        if (showExport) {
            ExportDialog(
                onExport = { kind ->
                    fun say(failed: String): (ELFTraceViewModel.SaveOutcome) -> Unit = { outcome ->
                        Messages.show(
                            when (outcome) {
                                is ELFTraceViewModel.SaveOutcome.Public -> "Saved to ${outcome.path}"
                                ELFTraceViewModel.SaveOutcome.Failed -> failed
                            }
                        )
                    }
                    when (kind) {
                        Export.Library -> viewModel.savePatchedBinary(context, say("Failed to export binary"))
                        Export.Code -> viewModel.showCodeExport()
                        Export.ReportMarkdown -> viewModel.exportAnalysisReport(context, say("Failed to write report"))
                        Export.ReportHtml -> viewModel.exportAnalysisReportHtml(context, say("Failed to write report"))
                        Export.Signatures -> viewModel.exportSignatures(context, say("Failed to export signatures"))
                    }
                },
                onDismiss = { showExport = false }
            )
        }

        if (showMcpDialog) {
            io.elftrace.app.ui.components.McpServerDialog(
                onDismiss = { showMcpDialog = false }
            )
        }
    }
}

/** What to look at next in the library that was just opened, until it is dismissed. */
@Composable
private fun SuggestionRow(viewModel: ELFTraceViewModel, info: io.elftrace.app.core.models.ElfInfo) {
    val origin by viewModel.origin.collectAsState()
    val fileName by viewModel.currentFileName.collectAsState()
    var hidden by rememberSaveable(fileName) { mutableStateOf(false) }
    if (hidden) return
    val suggestions = remember(info, fileName, origin) { suggestionsFor(info, fileName, origin != null) }
    SuggestionChips(suggestions, onHide = { hidden = true }) { suggestion ->
        when (val target = suggestion.target) {
            is SuggestionTarget.OpenTool -> viewModel.tools.open(target.tool)
            is SuggestionTarget.Filter -> viewModel.symbolFilter.value = target.key
            is SuggestionTarget.AnalysisTab -> {
                viewModel.analysisSubTab.value = target.tab
                viewModel.navigateTo(io.elftrace.app.viewmodel.Screen.Analysis)
            }
        }
    }
}

@Composable
internal fun SuggestionChips(suggestions: List<Suggestion>, onHide: () -> Unit, onOpen: (Suggestion) -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(Modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Row(
            Modifier.weight(1f).horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            suggestions.forEach { suggestion ->
                ChoiceChip(suggestion.text, selected = false, onClick = { onOpen(suggestion) }, translate = false)
            }
        }
        IconButton(onClick = onHide, modifier = Modifier.touchIconSize()) {
            Icon(
                Icons.Default.Close,
                contentDescription = tr("Hide suggestions"),
                tint = colors.textSecondary,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}

/**
 * Equal-width segmented switch used by the binary layout sheet.
 */
@Composable
private fun BinaryTabRow(
    tabs: List<Pair<String, Int?>>,
    selected: Int,
    onSelect: (Int) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(9.dp))
            .background(colors.card)
            .border(1.dp, colors.border, RoundedCornerShape(9.dp))
            .padding(3.dp)
            .selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        tabs.forEachIndexed { index, (label, count) ->
            val isSelected = selected == index
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(7.dp))
                    .background(if (isSelected) colors.primary.copy(alpha = 0.16f) else Color.Transparent)
                    .selectable(
                        selected = isSelected,
                        role = Role.Tab,
                        onClick = { onSelect(index) }
                    )
                    .heightIn(min = 30.dp)
                    .padding(horizontal = 6.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = tr(label),
                    fontSize = 11.5.sp,
                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (isSelected) colors.textPrimary else colors.textSecondary,
                    maxLines = 1
                )
                if (count != null) {
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = count.toString(),
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = SmallText,
                        color = if (isSelected) colors.primary else colors.textSecondary,
                        maxLines = 1
                    )
                }
            }
        }
    }
}

/**
 * One segment or section as a flat list row: name and offset on the left, the
 * size right-aligned, permission flags in a narrow right column. Rows carry no
 * hairline between them, the way the symbol list reads in `Files`.
 */
@Composable
internal fun LayoutRow(
    name: String,
    offset: String,
    size: String,
    flags: String,
    isExec: Boolean,
    onClickLabel: String,
    onClick: (() -> Unit)?
) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (onClick != null) {
                    Modifier.clickable(
                        role = Role.Button,
                        onClickLabel = onClickLabel,
                        onClick = onClick
                    )
                } else {
                    Modifier
                }
            )
            .heightIn(min = rowHeight())
            .padding(vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = name,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(1.dp))
            Row(Modifier.fillMaxWidth()) {
                Text(
                    text = offset,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText,
                    color = colors.textSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.weight(1f))
                Text(
                    text = size,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText,
                    color = colors.textSecondary,
                    textAlign = TextAlign.End,
                    maxLines = 1
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Text(
            text = flags.ifEmpty { "—" },
            fontFamily = LocalCodeFontFamily.current,
            fontSize = SmallText,
            fontWeight = FontWeight.Bold,
            color = if (isExec) colors.annotation else colors.address,
            textAlign = TextAlign.End,
            maxLines = 1,
            modifier = Modifier.width(34.dp)
        )
    }
}

/**
 * One label/value line of binary metadata: fixed-width label column so the
 * values line up down the card instead of drifting with label length.
 */
@Composable
internal fun MetadataRow(
    label: String,
    value: String,
    trailing: String? = null,
    maxLines: Int = Int.MAX_VALUE,
    onClick: (() -> Unit)? = null
) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (onClick != null) {
                    Modifier.clickable(
                        onClickLabel = "Show all dependencies",
                        role = Role.Button,
                        onClick = onClick
                    )
                } else {
                    Modifier
                }
            )
            .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
            .padding(vertical = 9.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = tr(label),
            color = colors.textSecondary,
            fontSize = SmallText,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 1.sp,
            modifier = Modifier.width(96.dp).padding(top = 1.dp)
        )
        Text(
            text = value,
            color = colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.5.sp,
            lineHeight = 16.sp,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            MetaChip(trailing, tone = MetaTone.Muted)
        }
    }
}

/**
 * Hand the open cached document to another app through the app's FileProvider.
 * The receiver gets a temporary read grant on the cache URI; nothing outside
 * cacheDir is ever offered.
 */
private fun shareDocument(context: Context, path: String?, fileName: String) {
    val file = path?.let { File(it) }
    if (file == null || !file.exists()) {
        Messages.show("The open file is no longer in the cache")
        return
    }
    try {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
        val mime = when {
            fileName.endsWith(".apk", ignoreCase = true) -> "application/vnd.android.package-archive"
            fileName.endsWith(".so", ignoreCase = true) -> "application/x-sharedlib"
            else -> "application/octet-stream"
        }
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            clipData = ClipData.newUri(context.contentResolver, fileName, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(send, "Share $fileName"))
    } catch (e: Exception) {
        Messages.show("Could not share file: ${e.message}")
    }
}

/**
 * Copy a URI into the build-diff cache folder, so the report can read both
 * images while the current file stays the open document. Only the last two
 * copies survive; a comparison does not use the shared [InputCache] and must
 * not evict the file the user has open.
 */
internal suspend fun copyForDiff(context: Context, uri: Uri): File? =
    withContext(Dispatchers.IO) {
        val name = InputCache.displayName(context, uri, "compare.so")
        val safe = name.substringAfterLast('/').substringAfterLast('\\')
            .ifEmpty { "compare.so" }
        val dir = File(context.cacheDir, "diff").apply { mkdirs() }
        // A folder for each copy, so the file keeps the name the sheet shows.
        val folder = File(dir, "${System.nanoTime()}").apply { mkdirs() }
        val out = File(folder, safe)
        context.contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(out).use { output -> input.copyTo(output) }
        } ?: return@withContext null
        // Keep the most recent copy plus one; more than that is rarely useful.
        dir.listFiles()
            ?.filter { it != folder }
            ?.sortedByDescending { it.lastModified() }
            ?.drop(1)
            ?.forEach { it.deleteRecursively() }
        out
    }

/** e_machine to the name a reverse-engineer uses, for the file bar and the layout sheet. */
private fun archLabel(machine: Int): String = when (machine) {
    183 -> "AArch64 (ARM64)"
    40 -> "ARM32"
    62 -> "x86_64"
    3 -> "x86"
    243 -> "RISC-V 64"
    else -> "Machine $machine"
}

/**
 * The Native Links sheet: a Java `native` declaration per line, the library
 * and tag that implement it, and the address on the right. Rows stay flat on
 * the page background like Calls / Cross-References; the warm-sand library is
 * an annotation, not payload, and a tap opens that `.so` in Disasm.
 */
@Composable
internal fun NativeLinksDialog(
    label: String,
    report: NativeLinksReport?,
    loading: Boolean,
    error: String?,
    opening: String?,
    onRetry: () -> Unit,
    onOpen: (NativeLinkRow) -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(onDismissRequest = onDismiss) {
        NativeLinksSheet(label, report, loading, error, opening, onRetry, onOpen, onDismiss)
    }
}

/** The sheet body, split from its window so it can be rendered on the JVM. */
@Composable
internal fun NativeLinksSheet(
    label: String,
    report: NativeLinksReport?,
    loading: Boolean,
    error: String?,
    opening: String?,
    onRetry: () -> Unit,
    onOpen: (NativeLinkRow) -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val filter = remember { TextFieldState() }
    val query = filter.text.toString()
    val rows = remember(report, query) {
        val needle = query.trim()
        report?.links.orEmpty().filter { row ->
            needle.isEmpty() ||
                row.className.contains(needle, ignoreCase = true) ||
                row.methodName.contains(needle, ignoreCase = true) ||
                row.signature.contains(needle, ignoreCase = true) ||
                row.library.contains(needle, ignoreCase = true)
        }
    }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.surface,
        border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(max = dialogMaxHeight())
    ) {
        Column(
            Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)
        ) {
            Text(
                text = tr("Native Links"),
                color = colors.primary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold, modifier = Modifier.heading()
            )
            Text(
                text = report?.let {
                    buildString {
                        append(label)
                        append("   ")
                        append(it.declared)
                        append(" native   ")
                        append(it.resolved)
                        append(" linked")
                        if (it.unresolved > 0) append("   ${it.unresolved} missing")
                    }
                } ?: label,
                color = colors.textSecondary,
                fontSize = 11.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(10.dp))
            FilterField(filter, "Filter class, method or library")
            Spacer(Modifier.height(8.dp))
            when {
                loading -> Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(22.dp),
                        color = colors.primary,
                        strokeWidth = 2.5.dp
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Scanning native links",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }
                error != null -> {
                    Text(
                        text = error,
                        color = colors.fault,
                        fontSize = 11.5.sp,
                        modifier = Modifier.padding(top = 8.dp)
                    )
                    DialogTextButton("Retry", tint = colors.primary, onClick = onRetry)
                }
                report == null -> Unit
                rows.isEmpty() -> Text(
                    text = if (query.isBlank()) {
                        "No native methods declared in this APK."
                    } else {
                        "No match for \"${query.trim()}\"."
                    },
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(vertical = 16.dp)
                )
                else -> LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    items(rows, key = { it.key }) { row ->
                        NativeLinkRowView(
                            row = row,
                            opening = opening,
                            onClick = { onOpen(row) }
                        )
                    }
                }
            }
            DialogFooter {
                DialogCloseButton(onClick = onDismiss)
            }
        }
    }
}

/** The class path is wider than the row, so the package prefix is cut and the class name is kept. */
internal const val CLASS_PATH_MAX_CHARS = 40

/** `arm64-v8a` -> `arm64`: the ABI tag is a hint next to the library, not the folder name. */
internal fun compactAbi(abi: String): String = when (abi) {
    "arm64-v8a" -> "arm64"
    "armeabi-v7a", "armeabi" -> "arm32"
    else -> abi
}

/**
 * Keeps the class name at the end of a slash-separated class path visible while the
 * package in between is elided: `com/applovin/impl/sdk/NativeCrashReporter` becomes
 * `com/.../NativeCrashReporter`. Paths that already fit are returned unchanged.
 */
internal fun compactClassName(path: String, maxChars: Int = CLASS_PATH_MAX_CHARS): String {
    if (path.length <= maxChars) return path
    val segments = path.split('/')
    val name = segments.last()
    if (segments.size == 1) return middleEllipsis(name, maxChars)
    val prefix = "${segments.first()}/.../"
    val room = (maxChars - prefix.length).coerceAtLeast(6)
    return prefix + if (name.length <= room) name else middleEllipsis(name, room)
}

/** Both ends of [text] kept, the middle replaced by `...`, so the tail never silently disappears. */
internal fun middleEllipsis(text: String, maxChars: Int): String {
    if (text.length <= maxChars) return text
    if (maxChars <= 3) return text.take(maxChars)
    val keep = maxChars - 3
    val head = (keep + 1) / 2
    val tail = keep - head
    return text.take(head) + "..." + if (tail > 0) text.takeLast(tail) else ""
}

@Composable
private fun NativeLinkRowView(row: NativeLinkRow, opening: String?, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val busy = opening == row.key
    FlatRow(
        onClick = if (row.implemented && opening == null) onClick else null,
        onClickLabel = if (row.implemented) "Open ${row.methodName} in Disasm" else null
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = row.methodName,
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = compactClassName(row.className),
                color = colors.textSecondary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.StartEllipsis
            )
            if (row.implemented) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = row.library,
                        color = colors.annotation,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = SmallText,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = compactAbi(row.abi),
                        color = colors.textSecondary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = SmallText,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Visible
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (row.kind == "register_natives") "RegisterNatives" else row.kind,
                        color = colors.textSecondary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = SmallText,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Visible
                    )
                }
            } else {
                Text(
                    text = tr("no implementation in this package"),
                    color = colors.textSecondary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        Text(
            text = when {
                busy -> "opening"
                row.implemented -> "0x%08X".format(row.address)
                else -> "missing"
            },
            color = if (row.implemented && !busy) colors.address else colors.textSecondary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

/**
 * The durable patch journal of the open binary: every applied patch with its
 * before/after bytes, oldest first. Export writes a Markdown report into
 * Download/ so a patch session can be reviewed or shared.
 */
@Composable
private fun PatchHistoryDialog(
    rows: List<ELFTraceViewModel.JournalRow>,
    onDismiss: () -> Unit,
    onOpenAddress: (Long) -> Unit,
    onExport: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Dialog(onDismissRequest = onDismiss) {
        BoxWithConstraints {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = dialogMaxHeight(maxHeight))
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        tr("Patch history"),
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = colors.textPrimary,
                        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp)
                    )
                    if (rows.isEmpty()) {
                        Text(
                            "No durable patches for this binary yet. Patches appear here after they are applied.",
                            fontSize = 12.sp,
                            color = colors.textSecondary,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
                        )
                    } else {
                        Column(
                            modifier = Modifier
                                .weight(1f, fill = false)
                                .verticalScroll(rememberScrollState())
                                .padding(horizontal = 16.dp, vertical = 6.dp)
                        ) {
                            rows.asReversed().forEach { row ->
                                Column(
                                    Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable { onOpenAddress(row.address) }
                                        .padding(horizontal = 6.dp, vertical = 6.dp)
                                ) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            "0x%08X".format(row.address),
                                            fontSize = 11.sp,
                                            fontFamily = LocalCodeFontFamily.current,
                                            color = colors.address,
                                            modifier = Modifier.padding(vertical = 2.dp)
                                        )
                                        Spacer(Modifier.width(8.dp))
                                        Text(
                                            row.kind,
                                            fontSize = SmallText,
                                            color = colors.primary,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                    }
                                    Text(
                                        tr("before") + " " + row.original.joinToString(" ") { "%02x".format(it) },
                                        fontSize = SmallText,
                                        fontFamily = LocalCodeFontFamily.current,
                                        color = colors.textSecondary,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        tr("after") + "  " + row.patched.joinToString(" ") { "%02x".format(it) },
                                        fontSize = SmallText,
                                        fontFamily = LocalCodeFontFamily.current,
                                        color = colors.textPrimary,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                        horizontalArrangement = Arrangement.End
                    ) {
                        DialogSecondaryButton(
                            label = "Export",
                            onClick = onExport,
                            enabled = rows.isNotEmpty()
                        )
                        Spacer(Modifier.width(8.dp))
                        DialogCloseButton(onClick = onDismiss)
                    }
                }
            }
        }
    }
}

/** Functions whose normalized code is identical. */
@Composable
internal fun CloneSheet(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val state by viewModel.insights.clones.state.collectAsState()
    LaunchedEffect(state) { if (state == Load.Idle) viewModel.insights.clones.load() }
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text(tr("Clone functions"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
                Text(
                    "Functions whose code is identical apart from operands and addresses.",
                    color = colors.textSecondary, fontSize = SmallText
                )
                Spacer(Modifier.height(8.dp))
                LoadContent(state, "Comparing functions…", { viewModel.insights.clones.run() }) { groups ->
                    if (groups.isEmpty()) {
                        Text("No clone groups found.", color = colors.textSecondary, fontSize = 12.sp)
                    } else {
                        LazyColumn(
                            modifier = Modifier.weight(1f, fill = false),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            items(groups, key = { it.fingerprint }) { group ->
                                Column(
                                    Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(8.dp))
                                        .background(colors.card)
                                        .padding(horizontal = 10.dp, vertical = 7.dp)
                                ) {
                                    Text(
                                        "${group.members.size} copies · ${group.size} B each",
                                        color = colors.primary, fontSize = SmallText, fontWeight = FontWeight.SemiBold
                                    )
                                    group.members.zip(group.names).take(8).forEach { (address, name) ->
                                        Text(
                                            "0x%08X  %s".format(address, name),
                                            color = colors.textPrimary,
                                            fontFamily = LocalCodeFontFamily.current,
                                            fontSize = SmallText,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    if (group.members.size > 8) {
                                        Text("… ${group.members.size - 8} more", color = colors.textSecondary, fontSize = SmallText)
                                    }
                                }
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                    horizontalArrangement = Arrangement.End
                ) {
                    DialogCloseButton(onClick = onDismiss)
                }
            }
        }
    }
}

/** Functions ranked by how many strings they reference, with a small sample. */
@Composable
internal fun StringHeatSheet(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val state by viewModel.insights.heatmap.state.collectAsState()
    LaunchedEffect(state) { if (state == Load.Idle) viewModel.insights.heatmap.load() }
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.fillMaxWidth().padding(16.dp)) {
                Text(tr("String heatmap"), color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
                LoadContent(state, "Finding the strings each function uses…", { viewModel.insights.heatmap.run() }) { heat ->
                    Text(
                        counted(heat.cells, "string reference") + " across " + counted(heat.rows.size, "function") +
                            (if (heat.truncated) ", the busiest listed." else "."),
                        color = colors.textSecondary, fontSize = SmallText
                    )
                    Spacer(Modifier.height(8.dp))
                    LazyColumn(
                        modifier = Modifier.weight(1f, fill = false),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(heat.rows, key = { it.function }) { row ->
                            Column(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(colors.card)
                                    .padding(horizontal = 10.dp, vertical = 6.dp)
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        row.function_name,
                                        color = colors.textPrimary,
                                        fontFamily = LocalCodeFontFamily.current,
                                        fontSize = 11.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Text("${row.strings}", color = colors.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                Text(
                                    row.sample.joinToString("  ·  "),
                                    color = colors.textSecondary,
                                    fontFamily = LocalCodeFontFamily.current,
                                    fontSize = SmallText,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                    horizontalArrangement = Arrangement.End
                ) {
                    DialogCloseButton(onClick = onDismiss)
                }
            }
        }
    }
}
