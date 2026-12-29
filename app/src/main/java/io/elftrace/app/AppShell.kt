package io.elftrace.app

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.WindowLayout
import io.elftrace.app.ui.components.JobsMark
import io.elftrace.app.ui.screens.*
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.*

/**
 * The frame around the screens: a bar below them on a phone, a rail beside
 * them where the width is spare, and on a wide window with an open file the
 * code next to the list it is picked from. Choosing Code there gives it the
 * whole width.
 */
@Composable
internal fun AppShell(
    window: WindowLayout,
    screen: Screen,
    codeBeside: Boolean,
    onNavigate: (Screen) -> Unit,
    hidePlugins: Boolean,
    jobs: List<RunningJob> = emptyList(),
    list: @Composable (Screen) -> Unit,
    code: @Composable () -> Unit
) {
    val colors = LocalELFTraceColors.current
    // Each screen keeps its own saved state, so leaving Files or Analysis to
    // look at a function and coming back lands on the same search text and
    // scroll position instead of a fresh screen.
    val states = rememberSaveableStateHolder()
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = colors.bg,
        contentWindowInsets = ScaffoldDefaults.contentWindowInsets,
        bottomBar = {
            Column(Modifier.background(colors.bg)) {
                JobsMark(jobs)
                if (!window.hasRail) BottomNavBar(screen, onNavigate, colors, hidePlugins)
            }
        }
    ) { insets ->
        Row(Modifier.fillMaxSize().background(colors.bg).padding(insets)) {
            if (window.hasRail) NavRail(screen, onNavigate, colors, hidePlugins)
            if (screen != Screen.Code) {
                Box(
                    (if (codeBeside) Modifier.width(window.listPaneWidthDp.dp) else Modifier.weight(1f))
                        .fillMaxHeight()
                ) {
                    val key = when (screen) {
                        Screen.Analysis -> "analysis"
                        Screen.Plugins -> "plugins"
                        else -> "files"
                    }
                    states.SaveableStateProvider(key) { list(screen) }
                }
                if (codeBeside) VerticalDivider(color = colors.border)
            }
            if (screen == Screen.Code || codeBeside) {
                Box(Modifier.weight(1f).fillMaxHeight()) {
                    states.SaveableStateProvider("code") { code() }
                }
            }
        }
    }
}

/** The Code screen: the tabs of the open file over the chosen view. */
@Composable
internal fun CodePane(viewModel: ELFTraceViewModel, hermesActive: Boolean) {
    val codeTab by viewModel.codeSubTab.collectAsState()
    // A bundle has no control-flow graph, so the Flowchart tab is not offered
    // while one is open.
    val codeTabs = if (hermesActive) {
        listOf("Disasm", "Decompile", "Hex")
    } else {
        listOf("Disasm", "Decompile", "Flowchart", "Hex")
    }
    // Index 2 means Hex in bundle mode and Flowchart otherwise; the view model
    // keeps the 0..3 ids.
    val selectedTab = if (hermesActive && codeTab == 3) 2 else codeTab
    LaunchedEffect(hermesActive) {
        if (hermesActive && codeTab == 2) viewModel.codeSubTab.value = 0
    }
    val states = rememberSaveableStateHolder()
    val second by viewModel.secondCodeTab.collectAsState()
    // Two views only of a library's function: a bundle's cannot follow each other.
    val split = second?.takeIf { !hermesActive }
    // Never the same view twice: the first gives way to what the other shows.
    LaunchedEffect(split, codeTab) {
        if (split == codeTab) viewModel.secondCodeTab.value = if (codeTab == 0) 1 else 0
    }
    val view: @Composable (Int) -> Unit = { tab ->
        states.SaveableStateProvider("code$tab") {
            when {
                tab == 0 && hermesActive -> HermesDisasmScreen(viewModel)
                tab == 0 -> DisasmScreen(viewModel)
                tab == 1 -> DecompileScreen(viewModel)
                hermesActive && tab == 2 -> HermesHexScreen(viewModel)
                tab == 2 -> FlowchartScreen(viewModel)
                else -> HexScreen(viewModel)
            }
        }
    }
    Column(modifier = Modifier.fillMaxSize()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) {
                ELFTraceTopTabBar(
                    selectedTabIndex = selectedTab,
                    tabs = codeTabs,
                    onTabSelected = { index ->
                        viewModel.codeSubTab.value = if (hermesActive && index == 2) 3 else index
                    }
                )
            }
            if (!hermesActive) {
                IconButton(onClick = viewModel::toggleSecondView, modifier = Modifier.size(44.dp)) {
                    Icon(
                        Icons.Default.VerticalSplit,
                        contentDescription = tr(if (split == null) "Show two views" else "Show one view"),
                        tint = if (split == null) LocalELFTraceColors.current.textSecondary else LocalELFTraceColors.current.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }
        if (split == null || split == codeTab) {
            view(selectedTab)
        } else {
            TwoViews(
                first = { view(selectedTab) },
                second = {
                    Column {
                        // The view already on the other side is not offered.
                        val others = codeTabs.indices.filter { it != selectedTab }
                        ELFTraceTopTabBar(
                            selectedTabIndex = others.indexOf(split),
                            tabs = others.map { codeTabs[it] },
                            onTabSelected = { viewModel.secondCodeTab.value = others[it] }
                        )
                        view(split)
                    }
                }
            )
        }
    }
}

/** Two views side by side where the width allows it, else one above the other. */
@Composable
internal fun TwoViews(first: @Composable () -> Unit, second: @Composable () -> Unit) {
    val colors = LocalELFTraceColors.current
    BoxWithConstraints(Modifier.fillMaxSize()) {
        if (maxWidth >= SideBySideMinWidth) {
            Row(Modifier.fillMaxSize()) {
                Box(Modifier.weight(1f).fillMaxHeight()) { first() }
                VerticalDivider(color = colors.border)
                Box(Modifier.weight(1f).fillMaxHeight()) { second() }
            }
        } else {
            Column(Modifier.fillMaxSize()) {
                Box(Modifier.weight(1f).fillMaxWidth()) { first() }
                HorizontalDivider(color = colors.border)
                Box(Modifier.weight(1f).fillMaxWidth()) { second() }
            }
        }
    }
}

private val SideBySideMinWidth = 640.dp

@Composable
internal fun AnalysisPane(viewModel: ELFTraceViewModel, hermesActive: Boolean) {
    val analysisTab by viewModel.analysisSubTab.collectAsState()
    // A bundle is not an address-mapped image, so there is nothing to emulate,
    // scan or search by instruction.
    val tabs = if (hermesActive) {
        listOf(ANALYSIS_TAB_TOOLS to "Tools", ANALYSIS_TAB_STRINGS to "Strings")
    } else {
        listOf(
            ANALYSIS_TAB_TOOLS to "Tools",
            ANALYSIS_TAB_STRINGS to "Strings",
            ANALYSIS_TAB_EMULATE to "Emulate",
            ANALYSIS_TAB_SECURITY to "Security",
            ANALYSIS_TAB_SEARCH to "Search"
        )
    }
    val pane = analysisTab.takeIf { chosen -> tabs.any { it.first == chosen } } ?: ANALYSIS_TAB_TOOLS
    LaunchedEffect(pane) { viewModel.analysisSubTab.value = pane }
    val states = rememberSaveableStateHolder()
    Column(modifier = Modifier.fillMaxSize()) {
        ELFTraceTopTabBar(
            selectedTabIndex = tabs.indexOfFirst { it.first == pane },
            tabs = tabs.map { it.second },
            onTabSelected = { viewModel.analysisSubTab.value = tabs[it].first }
        )
        states.SaveableStateProvider("analysis$pane") {
            when (pane) {
                ANALYSIS_TAB_TOOLS -> ToolsScreen(viewModel)
                ANALYSIS_TAB_STRINGS -> StringsScreen(viewModel)
                ANALYSIS_TAB_EMULATE -> EmulateScreen(viewModel)
                ANALYSIS_TAB_SECURITY -> SecurityScreen(viewModel)
                else -> SearchScreen(viewModel)
            }
        }
    }
}

/** The navigation of a wide window, on the page background like the bottom bar. */
@Composable
internal fun NavRail(
    currentScreen: Screen,
    onNavigate: (Screen) -> Unit,
    colors: ELFTraceColors,
    hidePlugins: Boolean = false
) {
    Column(
        Modifier.width(RailWidth).fillMaxHeight().padding(vertical = 8.dp)
    ) {
        destinations(hidePlugins).forEach { destination ->
            NavItem(
                destination = destination,
                selected = currentScreen == destination.screen,
                onClick = { onNavigate(destination.screen) },
                colors = colors,
                modifier = Modifier.fillMaxWidth().heightIn(min = 60.dp)
            )
        }
    }
}

private val RailWidth = 72.dp

/**
 * Bottom navigation for portrait, where height is plentiful and a wide bar is
 * the familiar Android pattern.
 */
@Composable
internal fun BottomNavBar(
    currentScreen: Screen,
    onNavigate: (Screen) -> Unit,
    colors: ELFTraceColors,
    hidePlugins: Boolean = false
) {
    // With the keyboard up the navigation-bar inset sits under the IME, so
    // honouring it would leave a dead band between the bar and the keyboard.
    val imeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    // Flat, edge to edge and on the page background — the same surface as the
    // top strip, so the chrome around the content reads as one frame. No
    // hairline above it; the selected item's tint does the separating. The
    // background is painted before the inset padding, so it runs under the
    // system bar while the labels always sit above it.
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.bg)
            .windowInsetsPadding(
                WindowInsets.safeDrawing.only(
                    if (imeVisible) {
                        WindowInsetsSides.Horizontal
                    } else {
                        WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom
                    }
                )
            )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(BottomBarContentHeight),
            verticalAlignment = Alignment.CenterVertically
        ) {
            destinations(hidePlugins).forEach { destination ->
                NavItem(
                    destination = destination,
                    selected = currentScreen == destination.screen,
                    onClick = { onNavigate(destination.screen) },
                    colors = colors,
                    modifier = Modifier.weight(1f).fillMaxHeight()
                )
            }
        }
    }
}

/** Content height, excluding the system navigation inset below it. */
private val BottomBarContentHeight = 64.dp

@Composable
private fun NavItem(
    destination: NavDestination,
    selected: Boolean,
    onClick: () -> Unit,
    colors: ELFTraceColors,
    modifier: Modifier
) {
    val tint = if (selected) colors.primary else colors.textSecondary
    Column(
        modifier = modifier
            // No ripple: the tinted capsule and the label weight change are the
            // whole feedback, so tapping does not flash a grey box over the bar.
            .selectable(
                selected = selected,
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                role = Role.Tab,
                onClick = onClick
            ),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        // A 40 x 24 capsule instead of the Material pill: it hugs the icon, so
        // the selected tab reads as a highlight rather than a button.
        Box(
            modifier = Modifier
                .size(width = 40.dp, height = 24.dp)
                .background(
                    color = if (selected) colors.primary.copy(alpha = 0.16f) else Color.Transparent,
                    shape = RoundedCornerShape(12.dp)
                ),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = destination.icon,
                contentDescription = null,
                tint = tint,
                modifier = Modifier.size(20.dp)
            )
        }
        Spacer(Modifier.height(2.dp))
        Text(
            text = tr(destination.label),
            color = if (selected) colors.textPrimary else colors.textSecondary,
            fontSize = SmallText,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            maxLines = 1,
            softWrap = false
        )
    }
}

private data class NavDestination(val screen: Screen, val icon: ImageVector, val label: String)

private fun destinations(hidePlugins: Boolean): List<NavDestination> =
    if (hidePlugins) navDestinations.filter { it.screen != Screen.Plugins } else navDestinations

private val navDestinations = listOf(
    NavDestination(Screen.Files, Icons.Default.Folder, "Files"),
    NavDestination(Screen.Code, Icons.Default.Code, "Code"),
    NavDestination(Screen.Analysis, Icons.Default.Search, "Analysis"),
    NavDestination(Screen.Plugins, Icons.Default.Extension, "Plugins")
)

/**
 * The top navigation strip: one flat row of tabs on the page background. It has
 * no closing hairline and no indicator bar under the current tab — the strip and
 * the content below it read as one surface, and the selected tab is marked by
 * its colour and weight alone.
 */
@Composable
fun ELFTraceTopTabBar(
    selectedTabIndex: Int,
    tabs: List<String>,
    onTabSelected: (Int) -> Unit,
    /** For more tabs than fit side by side: each as wide as its name. */
    scrollable: Boolean = false
) {
    val colors = LocalELFTraceColors.current
    BoxWithConstraints(Modifier.fillMaxWidth().background(colors.bg)) {
        // Side by side, each tab has an equal share. A name too long for it
        // (large text, a translation) widens its tab and the strip scrolls.
        val least = if (scrollable) 0.dp else maxWidth / tabs.size.coerceAtLeast(1)
        val side = if (scrollable) 14.dp else 4.dp
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            tabs.forEachIndexed { index, title ->
                val selected = selectedTabIndex == index
                // Hand-rolled instead of Material's `Tab`, which always draws a
                // rectangular ripple and its own indicator. A tab is a view switch,
                // so the label colour is the whole feedback.
                Box(
                    modifier = Modifier
                        .keepInView(selected)
                        .widthIn(min = least)
                        .height(TopTabHeight)
                        .selectable(
                            selected = selected,
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            role = Role.Tab,
                            onClick = { onTabSelected(index) }
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = tr(title),
                        modifier = Modifier.padding(horizontal = side),
                        color = topTabLabelColor(selected, colors),
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        fontSize = 11.5.sp,
                        letterSpacing = 0.3.sp,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

/** Scrolls the row so that the chosen tab can be read. */
@Composable
private fun Modifier.keepInView(selected: Boolean): Modifier {
    val requester = remember { BringIntoViewRequester() }
    LaunchedEffect(selected) {
        if (!selected) return@LaunchedEffect
        // On the first frame the row has no size to scroll in yet.
        withFrameNanos { }
        requester.bringIntoView()
    }
    return bringIntoViewRequester(requester)
}

/** Slim enough to hand the pixels back to the code, tall enough for a thumb. */
private val TopTabHeight = 44.dp

/**
 * Only the current tab carries the accent; the rest are quiet metadata so the
 * selected view is obvious at a glance. The accent reads the same in both
 * themes — day mode's `primary` is dark enough to clear 4.5:1 at 11.5sp on the
 * page background, so the selected tab is never a black label in one mode and
 * a teal one in the other.
 */
internal fun topTabLabelColor(selected: Boolean, colors: ELFTraceColors): Color =
    if (selected) colors.primary else colors.textSecondary
