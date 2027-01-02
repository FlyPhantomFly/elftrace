package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.ELFTraceTopTabBar
import io.elftrace.app.core.DexNames
import io.elftrace.app.core.DexTarget
import io.elftrace.app.core.models.DexClass
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexMethod
import io.elftrace.app.core.models.DexReference
import io.elftrace.app.core.models.PackageLibrary
import io.elftrace.app.core.models.PackageSigning
import io.elftrace.app.core.models.PackageSummary
import io.elftrace.app.ui.theme.ChoiceChip
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FilterField
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.MetaChip
import io.elftrace.app.ui.theme.MetaTone
import io.elftrace.app.ui.theme.OverflowAction
import io.elftrace.app.ui.theme.OverflowMenu
import io.elftrace.app.ui.theme.SegmentedTabs
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.rememberReportingFieldState
import io.elftrace.app.ui.theme.rowHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.Loadable
import io.elftrace.app.viewmodel.NATIVE_LOOKUP
import io.elftrace.app.viewmodel.PackagePlace
import io.elftrace.app.viewmodel.PackageTab
import io.elftrace.app.viewmodel.PackageUiState
import io.elftrace.app.viewmodel.PagedRows
import kotlinx.coroutines.flow.distinctUntilChanged

/** Everything the package screen can ask for. */
internal class PackageActions(
    val back: () -> Unit = {},
    val selectTab: (PackageTab) -> Unit = {},
    val openClass: (String) -> Unit = {},
    val openMethod: (descriptor: String, name: String, signature: String, offset: Int?) -> Unit =
        { _, _, _, _ -> },
    val openNative: (descriptor: String, DexMethod) -> Unit = { _, _ -> },
    val openLibrary: (PackageLibrary) -> Unit = {},
    val showNativeLinks: () -> Unit = {},
    val filterClasses: (String) -> Unit = {},
    val filterStrings: (String) -> Unit = {},
    val filterResources: (String) -> Unit = {},
    val chooseResourceType: (String?) -> Unit = {},
    val findUses: (DexTarget, exact: Boolean) -> Unit = { _, _ -> },
    val loadMore: () -> Unit = {},
    val retry: () -> Unit = {},
    val previewEdit: (io.elftrace.app.core.models.DexEdit) -> Unit = {},
    val keepEdit: () -> Unit = {},
    val cancelEdit: () -> Unit = {},
    val removeEdit: (io.elftrace.app.core.models.DexEdit) -> Unit = {},
    val rebuild: () -> Unit = {}
)

private val TABS = listOf(
    PackageTab.Overview to "About|package",
    PackageTab.Classes to "Classes",
    PackageTab.Strings to "Strings",
    PackageTab.Uses to "Uses",
    PackageTab.Components to "Components",
    PackageTab.Resources to "Resources"
)

/**
 * An APK as a document of its own: what it is and who signed it, and its
 * bytecode from class to method to instruction.
 *
 * One header serves every depth. It names what is on screen, and its arrow and
 * the system back button take the same step, so a chain of links (a string, the
 * method that loads it, that method's caller) is always walked back one by one.
 *
 * [opening] names the library being extracted, or [NATIVE_LOOKUP] while the
 * package's libraries are scanned for a native method.
 */
@Composable
internal fun PackageScreen(state: PackageUiState, opening: String?, actions: PackageActions) {
    val colors = LocalELFTraceColors.current
    val place = state.place
    Column(Modifier.fillMaxSize().background(colors.bg)) {
        PackageHeader(state, actions)
        ELFTraceTopTabBar(
            selectedTabIndex = TABS.indexOfFirst { it.first == place.tab },
            tabs = TABS.map { it.second },
            onTabSelected = { actions.selectTab(TABS[it].first) },
            scrollable = true
        )
        if (state.edits.isNotEmpty() || state.otherEdits > 0) {
            EditsBar(state.edits, actions.removeEdit, actions.rebuild, state.otherEdits)
        }
        state.draft?.let { EditPreviewDialog(it, actions.keepEdit, actions.cancelEdit) }
        // Each place keeps its scroll position while links are followed from it.
        val places = rememberSaveableStateHolder()
        places.SaveableStateProvider(place.toString()) {
            Box(Modifier.fillMaxSize().padding(horizontal = 12.dp)) {
                when (place) {
                    is PackagePlace.ClassPage -> LoadedPane(state.classDetail, "Reading the class", actions) {
                        ClassPane(it, opening, actions)
                    }
                    is PackagePlace.MethodPage -> LoadedPane(state.code, "Disassembling", actions) {
                        CodePane(it, place.offset, state.code.loading, actions)
                    }
                    is PackagePlace.UsesPage -> UsesPane(state, actions)
                    is PackagePlace.Root -> when (place.tab) {
                        PackageTab.Overview -> LoadedPane(state.overview, "Checking the package", actions) {
                            OverviewPane(it, opening, actions)
                        }
                        PackageTab.Classes -> ClassesPane(state, actions)
                        PackageTab.Strings -> StringsPane(state, actions)
                        PackageTab.Uses -> UsesPane(state, actions)
                        PackageTab.Components -> LoadedPane(state.components, "Reading the manifest", actions) {
                            ComponentsPane(it, actions)
                        }
                        PackageTab.Resources -> ResourcesPane(state, actions)
                    }
                }
            }
        }
    }
}

/** The package bar on the Files screen, while a package is open. */
@Composable
internal fun PackageBar(state: PackageUiState, onOpen: () -> Unit, actions: List<OverflowAction>) {
    val colors = LocalELFTraceColors.current
    FlatRow(
        modifier = Modifier.background(colors.surface, RoundedCornerShape(8.dp)),
        onClick = onOpen,
        onClickLabel = "Open the package"
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = state.label,
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = state.overview.value?.let { "${tr("Package")}   ${tr(verdictTitle(it.signing))}" }
                    ?: "Package   classes, strings and signature",
                color = colors.textSecondary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = SmallText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        OverflowMenu(actions = actions, contentDescription = "Package actions")
    }
}

@Composable
private fun PackageHeader(state: PackageUiState, actions: PackageActions) {
    val colors = LocalELFTraceColors.current
    val (title, subtitle) = when (val place = state.place) {
        is PackagePlace.ClassPage ->
            DexNames.simpleName(place.descriptor) to DexNames.packageName(place.descriptor)
        is PackagePlace.MethodPage -> place.name to DexNames.className(place.descriptor)
        else -> state.label to (state.overview.value?.packageName ?: tr("Package"))
    }
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(end = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        IconButton(onClick = actions.back, modifier = Modifier.size(48.dp)) {
            Icon(
                Icons.AutoMirrored.Filled.ArrowBack,
                contentDescription = if (state.history.size > 1) "Back" else "Close the package",
                tint = colors.primary,
                modifier = Modifier.size(20.dp)
            )
        }
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                color = colors.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.semantics { heading() }
            )
            if (subtitle.isNotEmpty()) {
                Text(
                    text = subtitle,
                    color = colors.textSecondary,
                    fontFamily = LocalCodeFontFamily.current,
                    fontSize = SmallText,
                    maxLines = 1,
                    // The end of a package name says more than its start.
                    overflow = TextOverflow.StartEllipsis
                )
            }
        }
        OverflowMenu(
            contentDescription = "Package actions",
            actions = listOf(
                OverflowAction("Native Links") { actions.showNativeLinks() },
                OverflowAction("Rebuild App") { actions.rebuild() }
            )
        )
    }
}

// Overview

@Composable
private fun OverviewPane(summary: PackageSummary, opening: String?, actions: PackageActions) {
    val colors = LocalELFTraceColors.current
    LazyColumn(Modifier.fillMaxSize()) {
        item {
            Spacer(Modifier.height(4.dp))
            SignatureCard(summary.signing)
            Spacer(Modifier.height(8.dp))
        }
        item {
            Column(Modifier.padding(horizontal = 9.dp)) {
                summary.packageName?.let { Fact("Package", it) }
                versionText(summary)?.let { Fact("Version", it) }
                sdkText(summary)?.let { Fact("Android API", it) }
                summary.manifest?.launcher?.let { Fact("Launcher", it) }
                summary.manifestError?.let { Fact("Manifest", it, problem = true) }
            }
        }
        section("Built with")
        if (summary.fingerprints.isEmpty()) {
            note("No known packer, protection, framework or hooking library, judged by file names.")
        }
        items(summary.fingerprints) { found ->
            FlatRow {
                Column(Modifier.weight(1f)) {
                    RowTitle(found.name)
                    RowNote(found.evidence)
                }
                Spacer(Modifier.width(8.dp))
                MetaChip(
                    found.kind,
                    tone = if (found.kind == "framework") MetaTone.Muted else MetaTone.Annotation
                )
            }
        }
        val leads = summary.manifest?.surface.orEmpty()
        if (leads.isNotEmpty()) {
            section("Manifest", leads.size)
            leads.forEach { note(it) }
        }
        if (summary.anomalies.isNotEmpty()) {
            section("Archive oddities", summary.anomalies.size)
            note("Things a normal build does not produce and tools can disagree about.")
            items(summary.anomalies) { Problem(it, Modifier.padding(horizontal = 9.dp)) }
        }
        if (summary.splits.isNotEmpty()) {
            section("Split APKs", summary.splits.size)
            items(summary.splits) { FlatRow { RowTitle(it, Modifier.weight(1f)) } }
        }
        if (summary.dex.isNotEmpty()) {
            section("Bytecode", summary.dex.size)
            items(summary.dex) { dex ->
                FlatRow(
                    onClick = { actions.selectTab(PackageTab.Classes) },
                    onClickLabel = "Browse classes"
                ) {
                    Column(Modifier.weight(1f)) {
                        RowTitle(dex.name)
                        RowNote(
                            "${plural(dex.classes, "class", "classes")}   ${plural(dex.methods, "method")}"
                        )
                        // Only the first matters to Android; the second says a tool edited it.
                        if (!dex.checksumOk) {
                            Problem("The checksum is wrong, so Android refuses this file.")
                        } else if (!dex.signatureOk) {
                            Problem("The SHA-1 is wrong: a tool edited this file after it was built.")
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    RowValue(formatSize(dex.size))
                }
            }
        }
        val files = summary.libraries + summary.bundles
        if (files.isNotEmpty()) {
            section("Libraries and bundles", files.size)
            items(files) { file ->
                FlatRow(
                    onClick = if (opening == null) ({ actions.openLibrary(file) }) else null,
                    onClickLabel = "Open ${file.name.substringAfterLast('/')}"
                ) {
                    Column(Modifier.weight(1f)) {
                        RowTitle(file.name.substringAfterLast('/'))
                        RowNote(file.name.substringBeforeLast('/', ""))
                    }
                    Spacer(Modifier.width(8.dp))
                    RowValue(
                        when {
                            opening == file.name -> "opening"
                            file.size > 0 -> formatSize(file.size)
                            else -> ""
                        }
                    )
                }
            }
            item {
                DialogTextButton("Native Links", tint = colors.primary, onClick = actions.showNativeLinks)
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

/** The verdict in a few words, for the card and the package bar. */
internal fun verdictTitle(signing: PackageSigning): String = when {
    signing.verified -> "Signature verified"
    signing.verdict == "unsigned" -> "Not signed"
    signing.verdict == "unsupported" -> "Signature not checked"
    else -> "Signature does not verify"
}

@Composable
private fun SignatureCard(signing: PackageSigning) {
    val colors = LocalELFTraceColors.current
    val (icon, tint) = when {
        signing.verified -> Icons.Default.VerifiedUser to colors.address
        signing.verdict == "unsigned" || signing.verdict == "unsupported" ->
            Icons.Default.GppMaybe to colors.annotation
        else -> Icons.Default.GppBad to colors.fault
    }
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = tr(verdictTitle(signing)),
                    color = tint,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    signing.schemes.forEach { MetaChip(it, tone = MetaTone.Muted) }
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = when {
                    signing.verified ->
                        "The content is what this certificate signed. Compare the certificate with a " +
                            "copy you trust to know who that is."
                    signing.verdict == "unsigned" -> "Android does not install a package without a signature."
                    else -> signing.verificationError ?: signing.error ?: "The signature could not be checked."
                },
                color = colors.textSecondary,
                fontSize = 11.5.sp,
                lineHeight = 16.sp
            )
            signing.signerSha256?.let {
                Spacer(Modifier.height(10.dp))
                // Until the signature verifies, anyone can have put this certificate there.
                Fingerprint(
                    if (signing.verified) "Certificate SHA-256" else "Claimed certificate SHA-256", it
                )
            }
            if (signing.lineage.size > 1) {
                Spacer(Modifier.height(10.dp))
                Text(
                    text = "The signing key was changed. Each earlier key signed for the next one.",
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                signing.lineage.dropLast(1).asReversed().forEach { earlier ->
                    Spacer(Modifier.height(8.dp))
                    Fingerprint("Earlier certificate", earlier.sha256)
                    if (earlier.capabilities.isNotEmpty()) {
                        RowNote("still trusted for " + earlier.capabilities.joinToString { it.replace('_', ' ') }, lines = 2)
                    }
                }
            }
        }
    }
}

/** 64 hex digits, selectable, broken into two even lines on a phone. */
@Composable
private fun Fingerprint(label: String, sha256: String) {
    val colors = LocalELFTraceColors.current
    Eyebrow(label)
    Spacer(Modifier.height(2.dp))
    SelectionContainer {
        Text(
            text = sha256,
            color = colors.textPrimary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.sp,
            lineHeight = 16.sp
        )
    }
}

internal fun versionText(summary: PackageSummary): String? = when {
    summary.versionName != null && summary.versionCode != null ->
        "${summary.versionName} (${summary.versionCode})"
    else -> summary.versionName ?: summary.versionCode?.toString()
}

internal fun sdkText(summary: PackageSummary): String? = listOfNotNull(
    summary.minSdk?.let { "from $it" },
    summary.targetSdk?.let { "built for $it" }
).joinToString(", ").ifEmpty { null }

// Classes

@Composable
private fun ClassesPane(state: PackageUiState, actions: PackageActions) {
    PagedPane(
        rows = state.classes,
        question = state.classFilter,
        filter = {
            FilterField(rememberReportingFieldState(state.classFilter, onChange = actions.filterClasses), "Filter by class or package")
        },
        noun = "class" to "classes",
        loadingText = "Unpacking the bytecode",
        filtered = state.classFilter.isNotBlank(),
        actions = actions
    ) { row ->
        FlatRow(onClick = { actions.openClass(row.descriptor) }, onClickLabel = "Open the class") {
            Column(Modifier.weight(1f)) {
                RowTitle(DexNames.simpleName(row.descriptor))
                RowNote(DexNames.packageName(row.descriptor), startEllipsis = true)
            }
            Spacer(Modifier.width(8.dp))
            classKind(row.access)?.let {
                MetaChip(it, tone = MetaTone.Muted)
                Spacer(Modifier.width(8.dp))
            }
            RowValue(plural(row.methods.toLong(), "method"))
        }
    }
}

/** What a class is when it is not a plain class. */
internal fun classKind(access: String): String? {
    val words = access.split(' ')
    return listOf("annotation", "enum", "interface").firstOrNull { it in words }
}

@Composable
private fun ClassPane(detail: DexClass, opening: String?, actions: PackageActions) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val colors = LocalELFTraceColors.current
    LazyColumn(Modifier.fillMaxSize()) {
        item {
            Column(Modifier.padding(horizontal = 9.dp, vertical = 4.dp)) {
                Fact("Declared", detail.access.ifEmpty { "package-private" })
                detail.superclass?.takeIf { it != "Ljava/lang/Object;" }?.let { parent ->
                    Fact("Extends", DexNames.className(parent)) { actions.openClass(parent) }
                }
                detail.interfaces.forEach { parent ->
                    Fact("Implements", DexNames.className(parent)) { actions.openClass(parent) }
                }
                // R8 replaces the name with a map id, or with a constant.
                detail.sourceFile
                    ?.takeUnless { it.startsWith("r8-map-id-") || it == "SourceFile" }
                    ?.let { Fact("Source", it) }
                Fact("In", detail.dex)
            }
            DialogTextButton("Find uses", tint = colors.primary, onClick = {
                actions.findUses(DexTarget(DexTarget.Kind.Type, detail.descriptor), true)
            })
            SegmentedTabs(
                labels = listOf("Methods (${detail.methodList.size})", "Fields (${detail.fieldList.size})"),
                selected = tab,
                onSelect = { tab = it }
            )
            Spacer(Modifier.height(4.dp))
        }
        if (tab == 0) {
            if (detail.methodList.isEmpty()) note("This class declares no methods.")
            items(detail.methodList) { method ->
                MethodRow(detail.descriptor, method, opening, actions)
            }
        } else {
            if (detail.fieldList.isEmpty()) note("This class declares no fields.")
            items(detail.fieldList) { field ->
                FlatRow(
                    onClick = {
                        val text = "${detail.descriptor}->${field.name}:${field.type}"
                        actions.findUses(DexTarget(DexTarget.Kind.Field, text), true)
                    },
                    onClickLabel = "Find uses of ${field.name}"
                ) {
                    Column(Modifier.weight(1f)) {
                        RowTitle("${field.name}: ${DexNames.type(field.type)}")
                        RowNote(field.access)
                    }
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

/**
 * A method opens its bytecode; a `native` one opens the library function that
 * implements it. An abstract one has neither and is not a button.
 */
@Composable
private fun MethodRow(descriptor: String, method: DexMethod, opening: String?, actions: PackageActions) {
    val colors = LocalELFTraceColors.current
    val click: (() -> Unit)? = when {
        method.isNative && opening == null -> ({ actions.openNative(descriptor, method) })
        method.codeBytes > 0 -> ({ actions.openMethod(descriptor, method.name, method.signature, null) })
        else -> null
    }
    FlatRow(
        onClick = click,
        onClickLabel = if (method.isNative) "Open the native code" else "Open the bytecode"
    ) {
        Column(Modifier.weight(1f)) {
            RowTitle(method.name, color = if (method.isNative) colors.primary else null)
            RowNote(DexNames.signature(method.signature), lines = 2)
            if (method.access.isNotEmpty()) RowNote(method.access)
        }
        Spacer(Modifier.width(8.dp))
        when {
            method.isNative -> MetaChip(
                if (opening == NATIVE_LOOKUP) "looking" else "native", tone = MetaTone.Action
            )
            method.codeBytes > 0 -> RowValue(formatSize(method.codeBytes))
            else -> MetaChip("abstract", tone = MetaTone.Muted)
        }
    }
}

// Bytecode

@Composable
private fun CodePane(code: DexCode, wanted: Int?, loading: Boolean, actions: PackageActions) {
    val colors = LocalELFTraceColors.current
    var marked by rememberSaveable { mutableStateOf(wanted) }
    var picked by remember { mutableStateOf<DexTarget?>(null) }
    var changing by rememberSaveable { mutableStateOf(false) }
    var adding by rememberSaveable { mutableStateOf(false) }
    if (changing) {
        ChangeMethodDialog(code, onPreview = {
            changing = false
            actions.previewEdit(it)
        }, onDismiss = { changing = false })
    }
    if (adding) {
        AddCodeDialog(code, onPreview = {
            adding = false
            actions.previewEdit(it)
        }, onDismiss = { adding = false })
    }
    val list = rememberLazyListState()
    // Bring a newly marked instruction on screen, with the one before it for
    // context. Not when coming back: the list has its own position by then.
    var shown by rememberSaveable { mutableStateOf<Int?>(null) }
    LaunchedEffect(marked) {
        if (marked == shown) return@LaunchedEffect
        shown = marked
        // The facts above the listing are item 0.
        val row = code.instructions.indexOfFirst { it.offset == marked } + 1
        if (row > 0 && list.layoutInfo.visibleItemsInfo.none { it.index == row }) {
            list.scrollToItem(row - 1)
        }
    }
    LoadMoreAtEnd(list, code.truncated && !loading, actions.loadMore)
    LazyColumn(Modifier.fillMaxSize(), state = list) {
        item {
            Column(Modifier.padding(horizontal = 9.dp, vertical = 4.dp)) {
                Fact("Signature", DexNames.signature(code.signature))
                Fact("Declared", code.access.ifEmpty { "package-private" })
                Fact(
                    "Size",
                    plural(code.total.toLong(), "instruction") + ", " +
                        plural(code.registers.toLong(), "register")
                )
            }
            Row {
                DialogTextButton("Find uses", tint = colors.primary, onClick = {
                    val text = "${code.descriptor}->${code.name}${code.signature}"
                    actions.findUses(DexTarget(DexTarget.Kind.Method, text), true)
                })
                // Only a whole method can be changed: the bytecode is all there.
                if (!code.truncated && code.error == null && code.dex.isNotEmpty()) {
                    DialogTextButton("Change", tint = colors.primary, onClick = { changing = true })
                    DialogTextButton("Add", tint = colors.primary, onClick = { adding = true })
                }
            }
        }
        itemsIndexed(code.instructions) { _, instruction ->
            val reference = remember(instruction) {
                DexTarget.of(instruction.mnemonic, instruction.operands)
            }
            val jump = remember(instruction) { jumpTarget(instruction.operands) }
            val click: (() -> Unit)? = when {
                reference != null -> ({ picked = reference.second })
                jump != null -> ({ marked = jump })
                else -> null
            }
            InstructionLine(
                offset = instruction.offset,
                marked = marked == instruction.offset,
                onClick = click,
                onClickLabel = if (reference != null) "Open or find uses" else "Mark the target",
                mnemonic = instruction.mnemonic,
                registers = reference?.first ?: instruction.operands,
                target = reference?.second?.label
            )
        }
        if (code.truncated) item { SmallSpinner("Disassembling more") }
        code.error?.let {
            item { Problem("The listing stops here: $it", Modifier.padding(horizontal = 9.dp)) }
        }
        if (!code.truncated && code.handlers.isNotEmpty()) {
            section("Exception handlers", code.handlers.size)
            items(code.handlers) { RowNote(it, lines = 2, modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp)) }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
    picked?.let { TargetDialog(it, actions, onDismiss = { picked = null }) }
}

/** The code offset a branch goes to; null for anything else. */
internal fun jumpTarget(operands: String): Int? =
    JUMP.find(operands)?.groupValues?.get(1)?.toIntOrNull(16)

private val JUMP = Regex("""(?:^|, )0x([0-9a-f]{4,})$""")

@Composable
private fun InstructionLine(
    offset: Int,
    marked: Boolean,
    onClick: (() -> Unit)?,
    onClickLabel: String,
    mnemonic: String,
    registers: String,
    target: String?
) {
    val colors = LocalELFTraceColors.current
    FlatRow(selected = marked, selectionBar = false, onClick = onClick, onClickLabel = onClickLabel, dense = true) {
        Text(
            text = "%04x".format(offset),
            color = colors.address,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = SmallText,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.alignByBaseline()
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = buildAnnotatedString {
                withStyle(SpanStyle(color = colors.mnemonic, fontWeight = FontWeight.SemiBold)) { append(mnemonic) }
                if (registers.isNotEmpty()) {
                    withStyle(SpanStyle(color = colors.operands)) { append("  $registers") }
                }
                if (target != null) {
                    withStyle(SpanStyle(color = colors.annotation)) { append("  ${oneLine(target)}") }
                }
            },
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.5.sp,
            lineHeight = 16.sp,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f).alignByBaseline()
        )
    }
}

/** What an instruction refers to, in full, and where to go from it. */
@Composable
internal fun TargetDialog(target: DexTarget, actions: PackageActions, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)) {
                Text(
                    text = tr(
                        when (target.kind) {
                            DexTarget.Kind.Method -> "Method"
                            DexTarget.Kind.Field -> "Field"
                            DexTarget.Kind.Type -> "Class"
                            DexTarget.Kind.Text -> "String"
                        }
                    ),
                    color = colors.primary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(8.dp))
                SelectionContainer(
                    Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = target.text,
                        color = colors.textPrimary,
                        fontFamily = LocalCodeFontFamily.current,
                        fontSize = 12.sp,
                        lineHeight = 17.sp
                    )
                }
                val go = { action: () -> Unit ->
                    onDismiss()
                    action()
                }
                DialogFooter {
                    DialogSecondaryButton("Find Uses", onClick = { go { actions.findUses(target, true) } })
                    target.classDescriptor?.let { owner ->
                        Spacer(Modifier.width(8.dp))
                        val method = target.method
                        DialogPrimaryButton(
                            label = if (method != null) "Open Method" else "Open Class",
                            onClick = {
                                go {
                                    if (method != null) {
                                        actions.openMethod(owner, method.first, method.second, null)
                                    } else {
                                        actions.openClass(owner)
                                    }
                                }
                            }
                        )
                    }
                }
            }
        }
    }
}

// Strings

@Composable
private fun StringsPane(state: PackageUiState, actions: PackageActions) {
    PagedPane(
        rows = state.strings,
        question = state.stringFilter,
        filter = {
            FilterField(rememberReportingFieldState(state.stringFilter, onChange = actions.filterStrings), "Filter strings")
        },
        noun = "string" to "strings",
        loadingText = "Unpacking the bytecode",
        filtered = state.stringFilter.isNotEmpty(),
        actions = actions
    ) { row ->
        FlatRow(
            onClick = {
                // The engine cuts a very long string and marks it with an ellipsis.
                val cut = row.value.length >= LONG_STRING && row.value.endsWith("…")
                val text = if (cut) row.value.dropLast(1) else row.value
                actions.findUses(DexTarget(DexTarget.Kind.Text, text), !cut)
            },
            onClickLabel = "Find uses"
        ) {
            Text(
                text = oneLine(row.value).ifEmpty { "(empty)" },
                color = LocalELFTraceColors.current.textPrimary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

private const val LONG_STRING = 4000

/** Line breaks and tabs made visible, so a row stays a row. */
internal fun oneLine(text: String): String = buildString(minOf(text.length, 600)) {
    for (c in text.take(600)) {
        when (c) {
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> append(if (c.isISOControl()) '·' else c)
        }
    }
}

// Uses

@Composable
private fun UsesPane(state: PackageUiState, actions: PackageActions) {
    val query = state.usesQuery
    var kind by rememberSaveable(query) { mutableStateOf(query?.target?.kind ?: DexTarget.Kind.Method) }
    val field = rememberSaveable(query, saver = TextFieldState.Saver) {
        TextFieldState(query?.target?.text.orEmpty())
    }
    val text = field.text.toString()
    val ask = { if (text.isNotBlank()) actions.findUses(DexTarget(kind, text), false) }
    PagedPane(
        rows = state.uses,
        question = query.toString(),
        filter = {
            Row(
                Modifier.horizontalScroll(rememberScrollState()).padding(bottom = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf(
                    DexTarget.Kind.Method to "Method",
                    DexTarget.Kind.Field to "Field",
                    DexTarget.Kind.Type to "Class",
                    DexTarget.Kind.Text to "String"
                ).forEach { (value, label) ->
                    ChoiceChip(label = label, selected = kind == value, onClick = { kind = value })
                }
            }
            FilterField(
                state = field,
                placeholder = when (kind) {
                    DexTarget.Kind.Method -> "Cipher->getInstance"
                    DexTarget.Kind.Field -> "Build->MODEL"
                    DexTarget.Kind.Type -> "javax.crypto.Cipher"
                    DexTarget.Kind.Text -> "https://"
                },
                onSubmit = ask
            )
        },
        noun = "use" to "uses",
        loadingText = "Searching the bytecode",
        filtered = true,
        idle = if (query == null) {
            "Find every instruction that calls a method, reads or writes a field, or uses a class or " +
                "a string. Part of a name is enough."
        } else {
            null
        },
        actions = actions
    ) { row -> UseRow(row, query?.exact == true, actions) }
}

@Composable
private fun UseRow(row: DexReference, exact: Boolean, actions: PackageActions) {
    val colors = LocalELFTraceColors.current
    FlatRow(
        onClick = { actions.openMethod(row.descriptor, row.method, row.signature, row.offset) },
        onClickLabel = "Open where it is used"
    ) {
        Column(Modifier.weight(1f)) {
            RowTitle("${DexNames.simpleName(row.descriptor)}.${row.method}")
            RowNote(DexNames.packageName(row.descriptor), startEllipsis = true)
            // An exact search already says what is used, above the list.
            if (!exact) {
                val label = remember(row) {
                    val kind = when {
                        row.mnemonic.startsWith("const-string") -> DexTarget.Kind.Text
                        "->" !in row.target -> DexTarget.Kind.Type
                        "(" in row.target -> DexTarget.Kind.Method
                        else -> DexTarget.Kind.Field
                    }
                    oneLine(DexTarget(kind, row.target).label)
                }
                RowNote(label, color = colors.annotation, lines = 2)
            }
        }
        Spacer(Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            RowValue("%04x".format(row.offset))
            RowNote(row.mnemonic.substringBefore('/'))
        }
    }
}

// Shared pieces

/** A value that is loading, failed or there. */
@Composable
private fun <T> LoadedPane(
    value: Loadable<T>, loadingText: String, actions: PackageActions, content: @Composable (T) -> Unit
) {
    val shown = value.value
    when {
        shown != null -> content(shown)
        value.error != null -> ErrorPane(value.error, actions)
        else -> Spinner(loadingText)
    }
}

/** A filter over a list that grows as it is scrolled. */
@Composable
internal fun <T> PagedPane(
    rows: PagedRows<T>,
    /** What the rows answer; another question starts at the top again. */
    question: String,
    filter: @Composable ColumnScope.() -> Unit,
    noun: Pair<String, String>,
    loadingText: String,
    filtered: Boolean,
    actions: PackageActions,
    idle: String? = null,
    row: @Composable (T) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxSize()) {
        Spacer(Modifier.height(4.dp))
        filter()
        Text(
            text = when {
                idle != null -> idle
                rows.error != null -> ""
                rows.total >= 0 -> plural(rows.total.toLong(), noun.first, noun.second)
                rows.loading && rows.rows.isEmpty() -> ""
                else -> plural(rows.rows.size.toLong(), noun.first, noun.second) +
                    if (rows.more) " so far" else ""
            } + if (rows.loading && rows.rows.isNotEmpty()) "   searching" else "",
            color = colors.textSecondary,
            fontSize = 11.sp,
            lineHeight = 16.sp,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp)
        )
        val list = rememberSaveable(question, saver = LazyListState.Saver) { LazyListState() }
        LoadMoreAtEnd(list, rows.more && !rows.loading, actions.loadMore)
        when {
            idle != null -> Unit
            rows.error != null -> ErrorPane(rows.error, actions)
            rows.rows.isEmpty() && rows.loading -> Spinner(loadingText)
            rows.rows.isEmpty() -> Quiet(
                if (filtered) "Nothing matches." else "This package has none."
            )
            else -> LazyColumn(Modifier.fillMaxSize(), state = list) {
                items(rows.rows) { row(it) }
                if (rows.more) item { SmallSpinner("Loading more") }
                item { Spacer(Modifier.height(16.dp)) }
            }
        }
    }
}

/** Calls [load] when the last rows come into view. */
@Composable
private fun LoadMoreAtEnd(list: LazyListState, more: Boolean, load: () -> Unit) {
    LaunchedEffect(list, more) {
        if (!more) return@LaunchedEffect
        snapshotFlow {
            val shown = list.layoutInfo
            (shown.visibleItemsInfo.lastOrNull()?.index ?: 0) >= shown.totalItemsCount - 20
        }.distinctUntilChanged().collect { atEnd -> if (atEnd) load() }
    }
}

private fun LazyListScope.section(title: String, count: Int = 0) = item {
    Eyebrow(
        text = if (count > 0) "${tr(title).uppercase()}   $count" else tr(title).uppercase(),
        modifier = Modifier.padding(start = 9.dp, top = 18.dp, bottom = 4.dp).semantics { heading() }
    )
}

private fun LazyListScope.note(text: String) = item { Quiet(text) }

@Composable
private fun Quiet(text: String) {
    Text(
        text = text,
        color = LocalELFTraceColors.current.textSecondary,
        fontSize = 11.5.sp,
        lineHeight = 16.sp,
        modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp)
    )
}

@Composable
private fun Problem(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = LocalELFTraceColors.current.fault,
        fontSize = 11.5.sp,
        lineHeight = 16.sp,
        modifier = modifier.padding(vertical = 4.dp)
    )
}

@Composable
private fun Fact(label: String, value: String, problem: Boolean = false, onClick: (() -> Unit)? = null) {
    val colors = LocalELFTraceColors.current
    val text = @Composable {
        Text(
            text = value,
            color = when {
                problem -> colors.fault
                onClick != null -> colors.primary
                else -> colors.textPrimary
            },
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 11.5.sp,
            lineHeight = 16.sp
        )
    }
    FactRow(label, onClick) { if (onClick == null) SelectionContainer { text() } else text() }
}

@Composable
private fun FactRow(label: String, onClick: (() -> Unit)?, value: @Composable () -> Unit) {
    val colors = LocalELFTraceColors.current
    val row = Modifier
        .fillMaxWidth()
        .then(
            if (onClick == null) {
                Modifier
            } else {
                Modifier.clickable(role = Role.Button, onClick = onClick).heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
            }
        )
        .padding(vertical = 3.dp)
    val title = @Composable { modifier: Modifier ->
        Text(tr(label), modifier, color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
    }
    // Beside large text no column is left that a name fits in.
    if (LocalDensity.current.fontScale >= 1.5f) {
        Column(row) {
            title(Modifier)
            value()
        }
    } else {
        Row(row, verticalAlignment = Alignment.CenterVertically) {
            title(
                Modifier
                    .align(if (onClick == null) Alignment.Top else Alignment.CenterVertically)
                    .width(with(LocalDensity.current) { 88.sp.toDp() })
            )
            Box(Modifier.weight(1f)) { value() }
        }
    }
}

@Composable
private fun RowTitle(
    text: String,
    modifier: Modifier = Modifier,
    color: androidx.compose.ui.graphics.Color? = null
) {
    Text(
        text = text,
        color = color ?: LocalELFTraceColors.current.textPrimary,
        fontFamily = LocalCodeFontFamily.current,
        fontSize = 12.5.sp,
        fontWeight = FontWeight.SemiBold,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
        modifier = modifier
    )
}

@Composable
private fun RowNote(
    text: String,
    modifier: Modifier = Modifier,
    color: androidx.compose.ui.graphics.Color? = null,
    lines: Int = 1,
    startEllipsis: Boolean = false
) {
    if (text.isEmpty()) return
    Text(
        text = text,
        color = color ?: LocalELFTraceColors.current.textSecondary,
        fontFamily = LocalCodeFontFamily.current,
        fontSize = SmallText,
        lineHeight = 14.sp,
        maxLines = lines,
        overflow = if (startEllipsis && lines == 1) TextOverflow.StartEllipsis else TextOverflow.Ellipsis,
        modifier = modifier
    )
}

@Composable
private fun RowValue(text: String) {
    if (text.isEmpty()) return
    Text(
        text = text,
        color = LocalELFTraceColors.current.address,
        fontFamily = LocalCodeFontFamily.current,
        fontSize = SmallText,
        maxLines = 1,
        softWrap = false
    )
}

@Composable
private fun Spinner(text: String) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier = Modifier.fillMaxWidth().padding(vertical = 40.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        CircularProgressIndicator(Modifier.size(22.dp), color = colors.primary, strokeWidth = 2.5.dp)
        Spacer(Modifier.height(10.dp))
        Text(text = text, color = colors.textSecondary, fontSize = 12.sp)
    }
}

@Composable
private fun SmallSpinner(text: String) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier.padding(horizontal = 9.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        CircularProgressIndicator(Modifier.size(14.dp), color = colors.primary, strokeWidth = 2.dp)
        Spacer(Modifier.width(8.dp))
        Text(text = text, color = colors.textSecondary, fontSize = 11.sp)
    }
}

@Composable
private fun ErrorPane(error: String, actions: PackageActions) {
    Column(Modifier.padding(horizontal = 9.dp, vertical = 12.dp)) {
        val text = readableError(error)
        if (text != error) {
            // Not a failure: the framework is simply not part of an app.
            Quiet(text)
        } else {
            Problem(error)
            DialogTextButton("Retry", tint = LocalELFTraceColors.current.primary, onClick = actions.retry)
        }
    }
}

/**
 * The engine's refusals are written for an AI client and name MCP tools; these
 * two are ordinary answers to a tap on a framework class or inherited method.
 */
internal fun readableError(error: String): String = when {
    error.startsWith("no class ") ->
        "This class is not part of the package. It comes from Android or from a library on the device."
    " has no method " in error ->
        "This class does not declare the method itself. It inherits it from a parent class."
    " has no bytecode " in error ->
        "This method has no bytecode: it is abstract, or its code is in a native library."
    else -> error
}
