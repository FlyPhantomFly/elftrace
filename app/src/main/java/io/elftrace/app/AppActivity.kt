package io.elftrace.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.KeyEvent
import android.view.KeyboardShortcutGroup
import android.view.KeyboardShortcutInfo
import android.view.Menu
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.Density
import androidx.core.content.edit
import androidx.core.view.WindowCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import io.elftrace.app.core.AppLogo
import io.elftrace.app.core.InputCache
import io.elftrace.app.core.JobService
import io.elftrace.app.core.NativeBackend
import io.elftrace.app.core.UpdateNotification
import io.elftrace.app.core.UpdateSchedule
import io.elftrace.app.ui.components.LeaveOnSecondBack
import io.elftrace.app.ui.components.MessageBarHost
import io.elftrace.app.ui.rememberWindowLayout
import io.elftrace.app.ui.screens.*
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.RunningJob
import io.elftrace.app.viewmodel.Screen
import io.elftrace.app.viewmodel.Shortcut
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

class AppActivity : ComponentActivity() {

    private val viewModel: ELFTraceViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A first launch from another app's Open with / Share arrives here.
        // Rotation and restoration pass a saved state: the ViewModel already
        // holds any pending file, so do not import the old intent again.
        if (savedInstanceState == null) receiveIncomingIntent(intent)
        viewModel.loadRemembered()
        // Keeps the update-check job in step with Settings, for instance after
        // a backup brought the setting to a new phone. A matching job is left alone.
        runCatching { UpdateSchedule.apply(this) }
        lifecycleScope.launch(Dispatchers.Default) { runCatching { AppLogo.apply(applicationContext) } }
        // Out of sight, a job the user started shows in a notification.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                shownJob = null
                JobService.show(applicationContext, emptyList())
                JobService.clearFinished(applicationContext)
                awaitCancellation()
            }
        }
        lifecycleScope.launch {
            viewModel.jobs.map { jobs -> jobs.filter { it.lasting } }.collect { jobs ->
                if (!lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                    showJobs(jobs)
                } else if (jobs.isNotEmpty()) {
                    askForNotifications()
                }
            }
        }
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
            val appearance = viewModel.appearance
            val systemDark = isSystemInDarkTheme()
            LaunchedEffect(systemDark, appearance.mode) { viewModel.syncDarkMode(systemDark) }

            val view = LocalView.current
            if (!view.isInEditMode) {
                SideEffect { syncSystemBarIcons(isDark) }
            }

            // Text scale is applied at the root so every screen, dialog and
            // measured text follows one setting; the code lists cap it further.
            val density = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(
                    density.density,
                    density.fontScale * appearance.textScale
                )
            ) {
                // Rotation keeps the portrait shell, so the system bars stay put in
                // either orientation.
                ELFTraceTheme(
                    mode = appearance.mode,
                    accent = appearance.accent,
                    codeFont = appearance.codeFont,
                    systemDark = systemDark,
                    customAccent = viewModel.customAppearance.accentColor,
                    wallpaper = viewModel.customAppearance.wallpaperFor(appearance.mode),
                    customCodeFont = viewModel.customCodeFontFamily(),
                    language = viewModel.language,
                    compactRows = appearance.compactRows
                ) {
                    val colors = LocalELFTraceColors.current
                    val currentScreen by viewModel.currentScreen.collectAsState()
                    val codeTab by viewModel.codeSubTab.collectAsState()
                    val analysisTab by viewModel.analysisSubTab.collectAsState()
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

                    val window = rememberWindowLayout()
                    val elfOpen = viewModel.bridge.collectAsState().value != null
                    val beside = window.isWide && (elfOpen || hermesActive)
                    SideEffect { viewModel.codeBeside = beside }

                    // Sheets and the package screen answer Back before these do. With
                    // nothing left to step back to, leaving the app takes two presses.
                    val trail by viewModel.trail.state.collectAsState()
                    val canStepBack = currentScreen != Screen.Files || (beside && trail.back.isNotEmpty())
                    LeaveOnSecondBack(atStart = !canStepBack)
                    BackHandler(enabled = canStepBack) { viewModel.systemBack() }
                    val jobs by viewModel.jobs.collectAsState()
                    AppShell(
                        window = window,
                        screen = currentScreen,
                        codeBeside = beside,
                        onNavigate = viewModel::chooseScreen,
                        hidePlugins = hermesActive,
                        jobs = jobs,
                        list = { screen ->
                            when (screen) {
                                Screen.Files, Screen.Code -> HomeScreen(viewModel)
                                Screen.Analysis -> AnalysisPane(viewModel, hermesActive)
                                Screen.Plugins -> PluginsScreen(viewModel)
                            }
                        },
                        code = { CodePane(viewModel, hermesActive) }
                    )
                    ToolHost(viewModel)
                    MessageBarHost()
                }
            }
        }
    }

    // Reached only when no focused field used the keys, so Ctrl+C still copies
    // a marked word and Alt+Left still moves the cursor.
    override fun onKeyShortcut(keyCode: Int, event: KeyEvent): Boolean {
        if (event.hasModifiers(KeyEvent.META_CTRL_ON) && event.repeatCount == 0) {
            val shortcut = Shortcut.of(keyCode)
            if (shortcut != null && viewModel.onShortcut(shortcut)) return true
        }
        return super.onKeyShortcut(keyCode, event)
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (keyCode == KeyEvent.KEYCODE_DPAD_LEFT &&
            event.hasModifiers(KeyEvent.META_ALT_ON) &&
            viewModel.stepBack()
        ) {
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onProvideKeyboardShortcuts(
        data: MutableList<KeyboardShortcutGroup>,
        menu: Menu?,
        deviceId: Int
    ) {
        super.onProvideKeyboardShortcuts(data, menu, deviceId)
        val items = Shortcut.entries.map { KeyboardShortcutInfo(it.label, it.keyCode, KeyEvent.META_CTRL_ON) } +
            KeyboardShortcutInfo("Previous function", KeyEvent.KEYCODE_DPAD_LEFT, KeyEvent.META_ALT_ON)
        data += KeyboardShortcutGroup(getString(R.string.app_name), items)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        receiveIncomingIntent(intent)
    }

    /**
     * Hand a VIEW/SEND intent's content URI to the ViewModel to import, or
     * open Settings at Updates for a tap on the update notification.
     */
    private fun receiveIncomingIntent(intent: Intent?) {
        if (intent?.action == UpdateNotification.ACTION_OPEN_UPDATES) {
            viewModel.requestUpdates()
            return
        }
        val incoming = InputCache.incomingFromIntent(intent) ?: return
        viewModel.receiveIncomingFile(incoming.uri, incoming.fallbackName)
    }

    override fun onStart() {
        super.onStart()
        viewModel.appOnScreen.value = true
    }

    override fun onStop() {
        super.onStop()
        viewModel.appOnScreen.value = false
        if (isChangingConfigurations) return
        viewModel.rememberPlace()
        showJobs(viewModel.jobs.value.filter { it.lasting })
    }

    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    /** Asks once, when the first long job gives a reason to: its notification needs the permission. */
    private fun askForNotifications() {
        if (Build.VERSION.SDK_INT < 33) return
        val asked = getSharedPreferences("jobs", MODE_PRIVATE)
        if (asked.getBoolean("asked", false)) return
        asked.edit { putBoolean("asked", true) }
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private var shownJob: String? = null

    /** The app is out of sight: says what still runs, and what has just ended. */
    private fun showJobs(jobs: List<RunningJob>) {
        val job = jobs.firstOrNull()
        val ended = shownJob?.takeIf { job == null }
        shownJob = job?.title
        JobService.show(applicationContext, jobs)
        if (ended != null) {
            JobService.finished(applicationContext, "$ended: finished. Open ELFTrace to see the result.")
        }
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
