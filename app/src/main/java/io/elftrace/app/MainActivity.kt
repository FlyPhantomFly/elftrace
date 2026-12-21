package io.elftrace.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.*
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
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import io.elftrace.app.core.InputCache
import io.elftrace.app.core.JNIBridge
import io.elftrace.app.core.NativeBackend
import io.elftrace.app.ui.screens.*
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Screen
import java.io.File

class MainActivity : ComponentActivity() {

    private val viewModel: ELFTraceViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A first launch from another app's Open with / Share arrives here.
        // Rotation and restoration pass a saved state: the ViewModel already
        // holds any pending file, so do not import the old intent again.
        if (savedInstanceState == null) receiveIncomingIntent(intent)
        // Pin the status-bar icon style to the app's own theme. The default call
        // reads the system night mode, so an app forced dark on a light phone
        // got dark icons on its dark background.
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(
                android.graphics.Color.TRANSPARENT,
                android.graphics.Color.TRANSPARENT
            ) { viewModel.isDarkMode.value }
        )
        installDecompilerBackend()
        setContent {
            val isDark by viewModel.isDarkMode.collectAsState()

            val view = LocalView.current
            if (!view.isInEditMode) {
                SideEffect { syncSystemBarIcons(isDark) }
            }

            // Rotation keeps the portrait shell, so the system bars stay put in
            // either orientation.
            ELFTraceTheme(darkTheme = isDark) {
                val colors = LocalELFTraceColors.current
                val currentScreen by viewModel.currentScreen.collectAsState()
                val codeTab by viewModel.codeSubTab.collectAsState()
                val analysisTab by viewModel.analysisSubTab.collectAsState()
                val canGoBack by viewModel.canGoBack.collectAsState()
                val hermes by viewModel.hermesSummary.collectAsState()
                val hermesActive = hermes != null
                // A bundle has no plugin surface, so the Plugins tab is not
                // offered while one is open; landing on it would show an empty
                // ELF-only screen, so a bundle switches the user back to Files.
                LaunchedEffect(hermesActive) {
                    if (hermesActive && viewModel.currentScreen.value == Screen.Plugins) {
                        viewModel.navigateTo(Screen.Files)
                    }
                }
                // System back walks the in-session function history before it
                // leaves the app, so stepping into a caller is always reversible.
                BackHandler(enabled = canGoBack) { viewModel.goBack() }

                Scaffold(
                    modifier = Modifier.fillMaxSize(),
                    containerColor = colors.bg,
                    contentWindowInsets = ScaffoldDefaults.contentWindowInsets,
                    bottomBar = {
                        BottomNavBar(
                            currentScreen = currentScreen,
                            onNavigate = viewModel::navigateTo,
                            colors = colors,
                            hidePlugins = hermesActive
                        )
                    }
                ) { innerPadding ->
                    Surface(
                        modifier = Modifier
                            .fillMaxSize(),
                        color = colors.bg
                    ) {
                        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                            // Each screen keeps its own saved state, so leaving
                            // Files or Analysis to look at a function and coming
                            // back lands on the same search text and scroll
                            // position instead of a fresh screen.
                            val screenStates = rememberSaveableStateHolder()
                            val screenKey = when (currentScreen) {
                                Screen.Files -> "files"
                                Screen.Code -> "code"
                                Screen.Analysis -> "analysis"
                                Screen.Plugins -> "plugins"
                            }
                            screenStates.SaveableStateProvider(screenKey) {
                                when (currentScreen) {
                                    Screen.Files -> HomeScreen(viewModel)

                                    Screen.Code -> {
                                        // A bundle has no control-flow graph, so the
                                        // Flowchart tab is not offered while one is open.
                                        val codeTabs = if (hermesActive) {
                                            listOf("Disasm", "Decompile", "Hex")
                                        } else {
                                            listOf("Disasm", "Decompile", "Flowchart", "Hex")
                                        }
                                        // Index 2 means Hex in bundle mode and Flowchart
                                        // otherwise; the view model keeps the 0..3 ids.
                                        val selectedTab = if (hermesActive && codeTab == 3) 2 else codeTab
                                        LaunchedEffect(hermesActive) {
                                            if (hermesActive && codeTab == 2) viewModel.codeSubTab.value = 0
                                        }

                                        Column(modifier = Modifier.fillMaxSize()) {
                                            ELFTraceTopTabBar(
                                                selectedTabIndex = selectedTab,
                                                tabs = codeTabs,
                                                onTabSelected = { index ->
                                                    viewModel.codeSubTab.value =
                                                        if (hermesActive && index == 2) 3 else index
                                                }
                                            )

                                            screenStates.SaveableStateProvider("code$selectedTab") {
                                                when {
                                                    selectedTab == 0 && hermesActive -> HermesDisasmScreen(viewModel)
                                                    selectedTab == 0 -> DisasmScreen(viewModel)
                                                    selectedTab == 1 -> DecompileScreen(viewModel)
                                                    hermesActive && selectedTab == 2 -> HermesHexScreen(viewModel)
                                                    selectedTab == 2 -> FlowchartScreen(viewModel)
                                                    else -> HexScreen(viewModel)
                                                }
                                            }
                                        }
                                    }

                                    Screen.Analysis -> {
                                        // A bundle is not an address-mapped image, so
                                        // there is nothing to emulate: Strings stays
                                        // and Emulate is not offered.
                                        val analysisTabs =
                                            if (hermesActive) listOf("Strings") else listOf("Strings", "Emulate")
                                        LaunchedEffect(hermesActive) {
                                            if (hermesActive) viewModel.analysisSubTab.value = 0
                                        }
                                        Column(modifier = Modifier.fillMaxSize()) {
                                            ELFTraceTopTabBar(
                                                selectedTabIndex = if (hermesActive) 0 else analysisTab,
                                                tabs = analysisTabs,
                                                onTabSelected = { viewModel.analysisSubTab.value = it }
                                            )

                                            val pane = if (hermesActive) 0 else analysisTab
                                            screenStates.SaveableStateProvider("analysis$pane") {
                                                if (pane == 0) {
                                                    StringsScreen(viewModel)
                                                } else {
                                                    EmulateScreen(viewModel)
                                                }
                                            }
                                        }
                                    }

                                    Screen.Plugins -> PluginsScreen(viewModel)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        receiveIncomingIntent(intent)
    }

    /** Hand a VIEW/SEND intent's content URI to the ViewModel to import. */
    private fun receiveIncomingIntent(intent: Intent?) {
        val incoming = InputCache.incomingFromIntent(intent) ?: return
        viewModel.receiveIncomingFile(incoming.uri, incoming.fallbackName)
    }

    // SystemUI can re-apply the system-night-mode icon style when the window
    // regains focus, so the app's own choice is re-asserted on resume and focus.
    override fun onResume() {
        super.onResume()
        syncSystemBarIcons(viewModel.isDarkMode.value)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) syncSystemBarIcons(viewModel.isDarkMode.value)
    }

    private fun syncSystemBarIcons(isDark: Boolean) {
        val controller = WindowCompat.getInsetsController(window, window.decorView)
        controller.isAppearanceLightStatusBars = !isDark
        controller.isAppearanceLightNavigationBars = !isDark
    }

    /**
     * The native decompiler backend needs directories that only the app can
     * name; [NativeBackend] unpacks and registers them (the MCP service does
     * the same, so it never depends on this activity having run).
     */
    private fun installDecompilerBackend() {
        Thread { NativeBackend.ensureInstalled(applicationContext) }.start()
    }
}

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
    val destinations = if (hidePlugins) {
        navDestinations.filter { it.screen != Screen.Plugins }
    } else {
        navDestinations
    }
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
                    if (imeVisible) WindowInsetsSides.Horizontal
                    else WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom
                )
            )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(BottomBarContentHeight),
            verticalAlignment = Alignment.CenterVertically
        ) {
            destinations.forEach { destination ->
                BottomNavItem(
                    destination = destination,
                    selected = currentScreen == destination.screen,
                    onClick = { onNavigate(destination.screen) },
                    colors = colors
                )
            }
        }
    }
}

/** Content height, excluding the system navigation inset below it. */
private val BottomBarContentHeight = 64.dp

@Composable
private fun RowScope.BottomNavItem(
    destination: NavDestination,
    selected: Boolean,
    onClick: () -> Unit,
    colors: ELFTraceColors
) {
    val tint = if (selected) colors.primary else colors.textSecondary
    Column(
        modifier = Modifier
            .weight(1f)
            .fillMaxHeight()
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
            text = destination.label,
            color = if (selected) colors.textPrimary else colors.textSecondary,
            fontSize = 10.5.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            maxLines = 1,
            softWrap = false
        )
    }
}

private data class NavDestination(val screen: Screen, val icon: ImageVector, val label: String)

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
    onTabSelected: (Int) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row(modifier = Modifier.fillMaxWidth().background(colors.bg)) {
        tabs.forEachIndexed { index, title ->
            val selected = selectedTabIndex == index
            // Hand-rolled instead of Material's `Tab`, which always draws a
            // rectangular ripple and its own indicator. A tab is a view switch,
            // so the label colour is the whole feedback.
            Box(
                modifier = Modifier
                    .weight(1f)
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
                    text = title,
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
