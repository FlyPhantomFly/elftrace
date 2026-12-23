package io.elftrace.app.ui.screens

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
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
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.core.content.FileProvider
import io.elftrace.app.core.InputCache
import io.elftrace.app.core.McpServer
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.core.models.NativeLinkRow
import io.elftrace.app.core.models.NativeLinksReport
import io.elftrace.app.core.models.addressHex
import io.elftrace.app.core.models.hexQueryOf
import io.elftrace.app.ui.OnKeyCommand
import io.elftrace.app.ui.RowSelection
import io.elftrace.app.ui.SelectionAction
import io.elftrace.app.ui.SelectionBar
import io.elftrace.app.ui.components.McpServerIcon
import io.elftrace.app.ui.components.ThemeToggleIcon
import io.elftrace.app.ui.copyText
import io.elftrace.app.ui.rememberWindowLayout
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ApkSource
import io.elftrace.app.viewmodel.CodeName
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.KeyCommand
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipInputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class ApkSoEntry(val entryName: String, val size: Long, val apkPath: String? = null)

data class InstalledApp(val label: String, val pkg: String, val apkPaths: List<String>)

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
                    Toast.makeText(
                        context,
                        "The copy of that file is gone. Open the file again: what you noted in it is kept.",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }
    }
    val bookmarks by viewModel.bookmarks.collectAsState()
    val openError by viewModel.openError.collectAsState()
    val hermesSummary by viewModel.hermesSummary.collectAsState()
    val hermesError by viewModel.hermesError.collectAsState()
    val apkSource by viewModel.apkSource.collectAsState()
    val nativeLinks by viewModel.nativeLinks.collectAsState()
    val nativeLinksLoading by viewModel.nativeLinksLoading.collectAsState()
    val nativeLinksError by viewModel.nativeLinksError.collectAsState()
    val nativeLinkOpening by viewModel.nativeLinkOpening.collectAsState()
    val nativeLinkJump by viewModel.nativeLinkJump.collectAsState()
    val incomingFile by viewModel.incomingFile.collectAsState()
    val packageState by viewModel.packageBrowser.state.collectAsState()

    LaunchedEffect(openError) {
        openError?.let {
            Toast.makeText(context, it, Toast.LENGTH_LONG).show()
            viewModel.openError.value = null
        }
    }
    LaunchedEffect(hermesError) {
        hermesError?.let {
            Toast.makeText(context, it, Toast.LENGTH_LONG).show()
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
    var showNativeLinks by remember { mutableStateOf(false) }
    var showBuildDiff by remember { mutableStateOf(false) }
    var diffPath by remember { mutableStateOf<String?>(null) }
    val identify by viewModel.functionIdentifier.state.collectAsState()
    val buildDiff by viewModel.buildDiff.collectAsState()
    val buildDiffLoading by viewModel.buildDiffLoading.collectAsState()
    val buildDiffError by viewModel.buildDiffError.collectAsState()
    // The links sheet closes itself once a row has landed in Disasm.
    LaunchedEffect(nativeLinkJump) {
        if (nativeLinkJump > 0) showNativeLinks = false
    }
    LaunchedEffect(showNativeLinks, apkSource?.key) {
        if (showNativeLinks) viewModel.loadNativeLinks()
    }

    var apkSoList by remember { mutableStateOf<List<ApkSoEntry>>(emptyList()) }
    var showApkPicker by remember { mutableStateOf(false) }
    var selectedApkUri by remember { mutableStateOf<Uri?>(null) }
    var isScanningApk by remember { mutableStateOf(false) }
    var isExtractingSo by remember { mutableStateOf(false) }
    var showInstalledPicker by remember { mutableStateOf(false) }
    var installedApps by remember { mutableStateOf<List<InstalledApp>>(emptyList()) }
    var isLoadingApps by remember { mutableStateOf(false) }
    var symFilter by remember { mutableStateOf("all") } // "all", "funcs", "jni"
    var showBinaryDialog by remember { mutableStateOf(false) }
    var showMcpDialog by remember { mutableStateOf(false) }
    var showLicenses by remember { mutableStateOf(false) }
    var showSettingsMenu by remember { mutableStateOf(false) }
    var mcpRunning by remember { mutableStateOf(false) }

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
                        Toast.makeText(context, "Failed to load bundle: ${e.message}", Toast.LENGTH_SHORT).show()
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
                        Toast.makeText(context, "Failed to load ELF: ${e.message}", Toast.LENGTH_SHORT).show()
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
                        selectedApkUri = selectedUri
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
                        viewModel.loadElf(tempFile.absolutePath, fileName)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        isScanningApk = false
                        Toast.makeText(context, "Failed to read file: ${e.message}", Toast.LENGTH_SHORT).show()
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
            Toast.makeText(context, "Failed to open shared file: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    val il2cppPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let { selectedUri ->
            coroutineScope.launch(Dispatchers.IO) {
                val fileName = InputCache.displayName(context, selectedUri)
                try {
                    val tempFile = InputCache.storeUri(context, selectedUri, fileName)
                    withContext(Dispatchers.Main) {
                        viewModel.resolveIl2CppMetadata(tempFile.absolutePath) { count ->
                            val msg = when {
                                count > 0 -> "Resolved $count Il2Cpp methods"
                                count == 0 -> "Metadata validated (use script.json for symbols)"
                                else -> "Failed to load Il2Cpp metadata"
                            }
                            Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                        }
                    }
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        Toast.makeText(context, "Failed to read file: ${e.message}", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let { selectedUri ->
            coroutineScope.launch(Dispatchers.IO) { importUri(selectedUri) }
        }
    }

    // The build-diff picker copies the second .so into its own cache folder, so
    // the report can read both images while the current one stays the open file.
    val diffPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let { selectedUri ->
            coroutineScope.launch(Dispatchers.IO) {
                try {
                    val file = copyForDiff(context, selectedUri)
                    withContext(Dispatchers.Main) { diffPath = file?.absolutePath }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        Toast.makeText(
                            context,
                            "Failed to read the second build: ${e.message}",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                }
            }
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
        val headerCard: @Composable () -> Unit = {
            Box(Modifier.fillMaxWidth()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = colors.surface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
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
                                text = "Bytecode & ELF",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 9.sp,
                                lineHeight = 11.sp,
                                color = colors.textSecondary,
                                letterSpacing = 0.4.sp,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            IconButton(onClick = {
                                mcpRunning = McpServer.isRunning()
                                showSettingsMenu = true
                            }, modifier = Modifier.size(38.dp)) {
                                Icon(
                                    Icons.Default.Settings,
                                    contentDescription = "Settings",
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            Spacer(Modifier.width(4.dp))
                            OutlinedButton(
                                onClick = {
                                    isLoadingApps = true
                                    coroutineScope.launch(Dispatchers.IO) {
                                        val apps = loadInstalledApps(context.packageManager)
                                        withContext(Dispatchers.Main) {
                                            isLoadingApps = false
                                            if (apps.isEmpty()) {
                                                Toast.makeText(context, "No installed apps found", Toast.LENGTH_SHORT).show()
                                            } else {
                                                installedApps = apps
                                                showInstalledPicker = true
                                            }
                                        }
                                    }
                                },
                                shape = RoundedCornerShape(8.dp),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                                modifier = Modifier.height(36.dp)
                            ) {
                                Text(
                                    text = "Apps",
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
                                    contentColor = Color.White
                                ),
                                shape = RoundedCornerShape(8.dp),
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 4.dp),
                                modifier = Modifier.height(36.dp)
                            ) {
                                Icon(Icons.Default.FileOpen, contentDescription = null, tint = Color.White, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = "Open",
                                    color = Color.White,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                    }
                }
                // Anchor at the card's bottom-right corner so the menu opens below the toolbar.
                Box(Modifier.align(Alignment.BottomEnd).size(1.dp)) {
                    SettingsMenu(
                        expanded = showSettingsMenu,
                        isDark = isDark,
                        mcpRunning = mcpRunning,
                        onDismiss = { showSettingsMenu = false },
                        onToggleTheme = {
                            showSettingsMenu = false
                            viewModel.toggleTheme()
                        },
                        onOpenMcp = {
                            showSettingsMenu = false
                            showMcpDialog = true
                        },
                        onOpenLicenses = {
                            showSettingsMenu = false
                            showLicenses = true
                        }
                    )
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
                                    "Bookmarks",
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
                                                    .clickable {
                                                        showBookmarksDialog = false
                                                        viewModel.showCode()
                                                        viewModel.selectFunction(bookmark.address, bookmark.name)
                                                    }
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
                                                        fontSize = 10.sp,
                                                        fontFamily = FontFamily.Monospace,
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
                                                    modifier = Modifier.size(36.dp)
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
                                                    modifier = Modifier.size(26.dp)
                                                ) {
                                                    Icon(
                                                        Icons.Default.Close,
                                                        contentDescription = "Remove bookmark",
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
                        .heightIn(min = 44.dp)
                        .padding(start = 12.dp, end = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = currentFileName.ifEmpty { "ELF Header Metadata" },
                            fontFamily = FontFamily.Monospace,
                            color = colors.textPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "$archName   $depCount   $symCount",
                            fontFamily = FontFamily.Monospace,
                            color = colors.textSecondary,
                            fontSize = 10.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    OverflowMenu(
                        contentDescription = "Binary actions",
                        actions = listOfNotNull(
                            OverflowAction("Il2Cpp JSON") {
                                il2cppPicker.launch(arrayOf("application/json", "*/*"))
                            },
                            OverflowAction("Bookmarks") { showBookmarksDialog = true },
                            OverflowAction("Compare Builds") { showBuildDiff = true },
                            OverflowAction("Recover Functions") {
                                viewModel.recoverFunctions { res ->
                                    val msg = when {
                                        res.error != null -> res.error
                                        res.added == 0 ->
                                            "No new functions" +
                                                (if (res.truncated) " — partial scan" else "")
                                        else ->
                                            "Recovered ${res.added} new " +
                                                (if (res.added == 1) "function" else "functions") +
                                                (if (res.truncated) " — partial scan" else "")
                                    }
                                    Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                                }
                            },
                            OverflowAction("Library Functions") { viewModel.functionIdentifier.show() },
                            OverflowAction("Recent Files", onClick = viewModel.recentFiles::show),
                            OverflowAction("Share") {
                                shareDocument(
                                    context,
                                    viewModel.currentDocumentPath(),
                                    currentFileName.ifEmpty { "target.so" }
                                )
                            },
                            // Only meaningful while a package is the source, so an
                            // APK's Java natives cannot be offered over a bare .so.
                            apkSource?.let {
                                OverflowAction("Native Links") { showNativeLinks = true }
                            }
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
                        .heightIn(min = 44.dp)
                        .padding(start = 12.dp, end = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = summary.file.ifEmpty { currentFileName },
                            fontFamily = FontFamily.Monospace,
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
                            fontFamily = FontFamily.Monospace,
                            color = colors.textSecondary,
                            fontSize = 10.5.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    OverflowMenu(
                        contentDescription = "Bundle actions",
                        actions = listOf(
                            OverflowAction("Compare Builds") { showBuildDiff = true },
                            OverflowAction("Export .bundle") {
                                viewModel.exportHermesBundle(context) { outcome ->
                                    when (outcome) {
                                        is ELFTraceViewModel.SaveOutcome.Public ->
                                            Toast.makeText(context, "Saved to ${outcome.path}", Toast.LENGTH_LONG).show()
                                        ELFTraceViewModel.SaveOutcome.Failed ->
                                            Toast.makeText(context, "Failed to export bundle", Toast.LENGTH_SHORT).show()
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
                                "jni" to "JNI"
                            ).forEach { (key, label) ->
                                ChoiceChip(
                                    label = label,
                                    selected = symFilter == key,
                                    onClick = { symFilter = key }
                                )
                            }
                        }
                        IconButton(onClick = {
                            showSearch = !showSearch
                            if (showSearch) searchFocus++ else search.clearText()
                        }, modifier = Modifier.size(36.dp)) {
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
                                Toast.makeText(context, "Added ${plural(added, "bookmark")}", Toast.LENGTH_SHORT).show()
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
                                        fontFamily = FontFamily.Monospace,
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
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.sp,
                                            maxLines = 1
                                        )
                                        Spacer(Modifier.width(10.dp))
                                        Text(
                                            text = "${sym.size} B",
                                            color = colors.textSecondary,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 10.sp,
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
                        showNativeLinks = { showNativeLinks = true },
                        filterClasses = browser::setClassFilter,
                        filterStrings = browser::setStringFilter,
                        filterResources = browser::setResourceFilter,
                        chooseResourceType = browser::setResourceType,
                        findUses = browser::findUses,
                        loadMore = browser::loadMore,
                        retry = browser::retry
                    )
                }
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
                            OverflowAction("Native Links") { showNativeLinks = true },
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

        // Pick a native library found in the APK.
        // Entries from an installed app carry an apkPath and selectedApkUri is
        // null, so the guard accepts either source.
        if (showApkPicker && (selectedApkUri != null || apkSoList.any { it.apkPath != null })) {
            Dialog(onDismissRequest = { showApkPicker = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text("Select Library or Bundle from APK", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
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
                                            coroutineScope.launch(Dispatchers.IO) {
                                                withContext(Dispatchers.Main) { isExtractingSo = true }
                                                val extracted = File(context.cacheDir, "extracted_$simpleName")
                                                val ok = if (entry.apkPath != null) {
                                                    extractSoFromFile(entry.apkPath, entry.entryName, extracted)
                                                } else {
                                                    extractSoFromUri(context, selectedApkUri!!, entry.entryName, extracted)
                                                }
                                                withContext(Dispatchers.Main) {
                                                    isExtractingSo = false
                                                    if (ok) {
                                                        showApkPicker = false
                                                        val isBundle = simpleName.endsWith(".hbc", ignoreCase = true) ||
                                                            simpleName.endsWith(".bundle", ignoreCase = true)
                                                        if (isBundle) {
                                                            viewModel.loadHermes(extracted.absolutePath, simpleName)
                                                        } else {
                                                            viewModel.loadElf(extracted.absolutePath, simpleName)
                                                        }
                                                    } else {
                                                        // A failed stream extraction can leave a
                                                        // truncated .so behind; never keep it.
                                                        extracted.delete()
                                                        Toast.makeText(context, "Failed to extract $simpleName", Toast.LENGTH_SHORT).show()
                                                    }
                                                }
                                            }
                                        }
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(simpleName, color = colors.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                            Text(entry.entryName, color = colors.textSecondary, fontSize = 10.sp, maxLines = 1)
                                        }
                                        Text(sizeMb, color = colors.address, fontFamily = FontFamily.Monospace, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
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
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                        Text(
                            text = "Installed Apps",
                            color = colors.primary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Tap an app to list its native libraries",
                            color = colors.textSecondary,
                            fontSize = 11.sp
                        )
                        Spacer(Modifier.height(8.dp))
                        if (isLoadingApps) {
                            Text("Loading…", color = colors.textSecondary, fontSize = 12.sp, modifier = Modifier.padding(vertical = 16.dp))
                        }
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            items(installedApps, key = { it.pkg }) { app ->
                                Card(
                                    colors = CardDefaults.cardColors(containerColor = colors.card),
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable {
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
                                                    viewModel.setApkSource(ApkSource(label = app.label, paths = app.apkPaths))
                                                    if (soList.isNotEmpty()) {
                                                        apkSoList = soList.sortedByDescending { it.size }
                                                        selectedApkUri = null
                                                        showInstalledPicker = false
                                                        showApkPicker = true
                                                    } else {
                                                        apkSoList = emptyList()
                                                        showInstalledPicker = false
                                                        viewModel.packageBrowser.open()
                                                    }
                                                }
                                            }
                                        }
                                ) {
                                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                                        Text(app.label, color = colors.textPrimary, fontWeight = FontWeight.Bold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(app.pkg, color = colors.textSecondary, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    }
                                }
                            }
                        }
                        DialogFooter {
                            DialogSecondaryButton(label = "Cancel", onClick = { showInstalledPicker = false })
                        }
                    }
                }
            }
        }

        // Native Links: the package's DEX `native` methods and the .so code
        // behind them. Rows jump straight to their address in Disasm.
        if (showNativeLinks && apkSource != null) {
            NativeLinksDialog(
                label = apkSource!!.label,
                report = nativeLinks,
                loading = nativeLinksLoading,
                error = nativeLinksError,
                opening = nativeLinkOpening,
                onRetry = { viewModel.loadNativeLinks() },
                onOpen = { viewModel.openNativeLink(it) },
                onDismiss = { showNativeLinks = false }
            )
        }

        // Compare Builds: the open file is the newer side; the picked one is
        // the older one. The sheet shows counts, changed rows and side-by-side
        // listing per selected function.
        if (showBuildDiff && (elfInfo != null || hermesSummary != null)) {
            BuildDiffDialog(
                fileKind = if (elfInfo != null) ".so" else "bundle",
                report = buildDiff,
                loading = buildDiffLoading,
                error = buildDiffError,
                pickedPath = diffPath,
                onPickOther = { diffPicker.launch(arrayOf("*/*")) },
                onRun = {
                    diffPath?.let { path -> viewModel.compareBuilds(path) }
                },
                onDismiss = {
                    showBuildDiff = false
                    viewModel.clearBuildDiff()
                }
            )
        }

        IdentifyDialog(identify, viewModel.functionIdentifier)
        RecentFilesDialog(recentFiles, viewModel.recentFiles, openRecent)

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
                                    text = "Binary Layout",
                                    color = colors.primary,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold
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
                                                            .heightIn(min = 40.dp)
                                                            .padding(vertical = 9.dp),
                                                        verticalAlignment = Alignment.CenterVertically
                                                    ) {
                                                        Text(
                                                            text = lib,
                                                            fontFamily = FontFamily.Monospace,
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

        if (showLicenses) {
            io.elftrace.app.ui.components.LicensesDialog(onDismiss = { showLicenses = false })
        }

        if (showMcpDialog) {
            io.elftrace.app.ui.components.McpServerDialog(
                onDismiss = { showMcpDialog = false }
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
                    .height(30.dp)
                    .padding(horizontal = 6.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = label,
                    fontSize = 11.5.sp,
                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (isSelected) colors.textPrimary else colors.textSecondary,
                    maxLines = 1
                )
                if (count != null) {
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = count.toString(),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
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
            .heightIn(min = 44.dp)
            .padding(vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = name,
                fontFamily = FontFamily.Monospace,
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
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = colors.textSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.weight(1f))
                Text(
                    text = size,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = colors.textSecondary,
                    textAlign = TextAlign.End,
                    maxLines = 1
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Text(
            text = flags.ifEmpty { "—" },
            fontFamily = FontFamily.Monospace,
            fontSize = 10.5.sp,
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
            .heightIn(min = 40.dp)
            .padding(vertical = 9.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            color = colors.textSecondary,
            fontSize = 9.5.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 1.sp,
            modifier = Modifier.width(96.dp).padding(top = 1.dp)
        )
        Text(
            text = value,
            color = colors.textPrimary,
            fontFamily = FontFamily.Monospace,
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
 * Stream-extracts only the requested .so from an APK/ZIP Uri; the archive
 * itself is never copied to storage.
 */
private fun extractSoFromUri(context: Context, uri: Uri, entryName: String, outFile: File): Boolean {
    return try {
        if (entryName.contains("!/")) {
            // Composite entry ("base.apk!/lib/arm64-v8a/libx.so") inside an .xapk/zip.
            // A ZipInputStream cannot be wrapped around another ZipInputStream (the
            // outer stream has already consumed the nested entry's local header), so
            // first buffer ONLY the nested .apk entry to a temp file, then scan that
            // fresh, seekable-from-zero zip for the requested .so.
            val parts = entryName.split("!/", limit = 2)
            val outerName = parts[0]
            val innerName = parts[1]
            val nestedTmp = File(context.cacheDir, "nested_${System.nanoTime()}.apk")
            try {
                var foundNested = false
                context.contentResolver.openInputStream(uri)?.use { stream ->
                    val zip = ZipInputStream(stream)
                    var entry = zip.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory && entry.name == outerName) {
                            FileOutputStream(nestedTmp).use { out -> zip.copyTo(out) }
                            foundNested = true
                            break
                        }
                        entry = zip.nextEntry
                    }
                }
                if (!foundNested) return false

                // Now scan the buffered nested APK with a fresh ZipInputStream.
                nestedTmp.inputStream().use { nestedStream ->
                    val nestedZip = ZipInputStream(nestedStream)
                    var nestedEntry = nestedZip.nextEntry
                    while (nestedEntry != null) {
                        if (!nestedEntry.isDirectory && nestedEntry.name == innerName) {
                            FileOutputStream(outFile).use { output -> nestedZip.copyTo(output) }
                            return true
                        }
                        nestedEntry = nestedZip.nextEntry
                    }
                }
                false
            } finally {
                nestedTmp.delete()
            }
        } else {
            // Plain entry directly inside the picked APK/zip.
            context.contentResolver.openInputStream(uri)?.use { stream ->
                val zip = ZipInputStream(stream)
                var entry = zip.nextEntry
                while (entry != null) {
                    if (!entry.isDirectory && entry.name == entryName) {
                        FileOutputStream(outFile).use { output -> zip.copyTo(output) }
                        return true
                    }
                    entry = zip.nextEntry
                }
            }
            false
        }
    } catch (_: Exception) {
        false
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
        Toast.makeText(context, "The open file is no longer in the cache", Toast.LENGTH_SHORT).show()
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
        Toast.makeText(context, "Could not share file: ${e.message}", Toast.LENGTH_SHORT).show()
    }
}

/**
 * Copy a URI into the build-diff cache folder, so the report can read both
 * images while the current file stays the open document. Only the last two
 * copies survive; a comparison does not use the shared [InputCache] and must
 * not evict the file the user has open.
 */
private suspend fun copyForDiff(context: Context, uri: Uri): File? =
    withContext(Dispatchers.IO) {
        val name = InputCache.displayName(context, uri, "compare.so")
        val safe = name.substringAfterLast('/').substringAfterLast('\\')
            .ifEmpty { "compare.so" }
        val dir = File(context.cacheDir, "diff").apply { mkdirs() }
        val out = File(dir, "${System.nanoTime()}_$safe")
        context.contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(out).use { output -> input.copyTo(output) }
        } ?: return@withContext null
        // Keep the most recent copy plus one; more than that is rarely useful.
        dir.listFiles()
            ?.filter { it.isFile && it != out }
            ?.sortedByDescending { it.lastModified() }
            ?.drop(1)
            ?.forEach { it.delete() }
        out
    }

/**
 * Enumerates launchable installed apps with their APK paths. Readable without
 * any permission: an app's own sourceDir/splitSourceDirs stay accessible to
 * other apps on Android 11+ even without <queries> entries — only the *list*
 * of other apps needs the queries declaration, which the manifest carries.
 */
private fun loadInstalledApps(pm: android.content.pm.PackageManager): List<InstalledApp> {
    val intent = android.content.Intent(android.content.Intent.ACTION_MAIN).apply {
        addCategory(android.content.Intent.CATEGORY_LAUNCHER)
    }
    val resolved = pm.queryIntentActivities(intent, 0)
    return resolved.asSequence()
        .map { it.activityInfo.applicationInfo }
        .filterNotNull()
        .distinctBy { it.packageName }
        .filter { it.packageName != "io.elftrace.app" }
        .map { appInfo ->
            val paths = buildList {
                appInfo.sourceDir?.let { add(it) }
                appInfo.splitSourceDirs?.let { addAll(it.filterNotNull()) }
            }
            InstalledApp(
                label = pm.getApplicationLabel(appInfo).toString(),
                pkg = appInfo.packageName,
                apkPaths = paths
            )
        }
        .filter { it.apkPaths.isNotEmpty() }
        .sortedBy { it.label.lowercase() }
        .toList()
}

/**
 * Extracts a .so entry straight from an installed APK path with ZipFile
 * (random access — no full-archive copy).
 */
private fun extractSoFromFile(apkPath: String, entryName: String, outFile: File): Boolean {
    return try {
        java.util.zip.ZipFile(apkPath).use { zip ->
            val entry = zip.getEntry(entryName) ?: return false
            zip.getInputStream(entry).use { input ->
                outFile.outputStream().use { output -> input.copyTo(output) }
            }
            true
        }
    } catch (_: Exception) {
        false
    }
}

/** The gear's menu: a dropdown below the header card, clear of the toolbar buttons. */
@Composable
internal fun SettingsMenu(
    expanded: Boolean,
    isDark: Boolean,
    mcpRunning: Boolean,
    onDismiss: () -> Unit,
    onToggleTheme: () -> Unit,
    onOpenMcp: () -> Unit,
    onOpenLicenses: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    // A floating popup: its own elevated surface plus a hairline and a real
    // shadow, so it reads as a layer above the page in both themes instead of
    // as another card in the column.
    val itemPadding = PaddingValues(start = 14.dp, end = 20.dp, top = 2.dp, bottom = 2.dp)
    DropdownMenu(
        expanded = expanded,
        onDismissRequest = onDismiss,
        offset = DpOffset(0.dp, 6.dp),
        containerColor = colors.elevated,
        shape = RoundedCornerShape(14.dp),
        tonalElevation = 0.dp,
        shadowElevation = 10.dp,
        border = androidx.compose.foundation.BorderStroke(1.dp, colors.elevatedBorder),
        modifier = Modifier.widthIn(min = 168.dp)
    ) {
        DropdownMenuItem(
            text = {
                Text(
                    if (isDark) "Night Mode" else "Day Mode",
                    color = colors.textPrimary,
                    fontSize = 14.sp
                )
            },
            leadingIcon = {
                ThemeToggleIcon(
                    isDark = isDark,
                    tint = if (isDark) Color(0xFFFFD54F) else colors.textSecondary
                )
            },
            contentPadding = itemPadding,
            onClick = onToggleTheme
        )
        DropdownMenuItem(
            text = {
                Text("MCP Server", color = colors.textPrimary, fontSize = 14.sp)
            },
            leadingIcon = {
                McpServerIcon(if (mcpRunning) colors.address else colors.textSecondary)
            },
            contentPadding = itemPadding,
            onClick = onOpenMcp
        )
        DropdownMenuItem(
            text = {
                Text("Licenses", color = colors.textPrimary, fontSize = 14.sp)
            },
            leadingIcon = {
                Icon(
                    Icons.Outlined.Info, contentDescription = null,
                    tint = colors.textSecondary, modifier = Modifier.size(20.dp)
                )
            },
            contentPadding = itemPadding,
            onClick = onOpenLicenses
        )
    }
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
                text = "Native Links",
                color = colors.primary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold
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
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = compactClassName(row.className),
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.StartEllipsis
            )
            if (row.implemented) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = row.library,
                        color = colors.annotation,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = compactAbi(row.abi),
                        color = colors.textSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Visible
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (row.kind == "register_natives") "RegisterNatives" else row.kind,
                        color = colors.textSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Visible
                    )
                }
            } else {
                Text(
                    text = "no implementation in this package",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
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
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}
