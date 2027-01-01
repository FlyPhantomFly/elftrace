package io.elftrace.app.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.AppLinks
import io.elftrace.app.core.AppUpdateChecker
import io.elftrace.app.core.LastUpdateCheck
import io.elftrace.app.core.Messages
import io.elftrace.app.core.ReleaseInfo
import io.elftrace.app.core.UpdateInterval
import io.elftrace.app.ui.theme.DialogCloseButton
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.DialogSecondaryButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCompactRows
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SegmentedTabs
import io.elftrace.app.ui.theme.SmallText
import io.elftrace.app.ui.theme.ThemedSwitch
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.rowHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.UpdateCheckState
import io.elftrace.app.viewmodel.UpdateInstallState
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/** The update-notification switch as the Updates tab shows it. */
data class UpdateNotifyUi(
    val enabled: Boolean = false,
    val interval: UpdateInterval = UpdateInterval.Weekly,
    /** On in Settings, but Android drops the notifications (permission or switch off). */
    val blocked: Boolean = false,
    val lastCheck: LastUpdateCheck? = null
)

/** Everything the Updates tab does beyond the manual check. */
data class UpdateActions(
    val onSetNotify: (Boolean) -> Unit = {},
    val onSetInterval: (UpdateInterval) -> Unit = {},
    val onOpenNotificationSettings: () -> Unit = {},
    val onInstall: (ReleaseInfo) -> Unit = {},
    val onCancelInstall: () -> Unit = {},
    val onAskAgain: (ReleaseInfo) -> Unit = {},
    val onAllowInstalls: () -> Unit = {}
)

/**
 * The Settings dialog: the gear on the Files screen. General holds the
 * appearance switch and the MCP server; Updates checks GitHub Releases on
 * demand; About describes the app and links to its docs, code and licenses.
 * The documentation and changelog links are pinned to the installed release.
 */
@Composable
internal fun SettingsDialog(
    versionName: String,
    versionCode: Int,
    isDark: Boolean,
    mcpRunning: Boolean,
    updateState: UpdateCheckState,
    onDismiss: () -> Unit,
    onToggleTheme: () -> Unit,
    onOpenMcp: () -> Unit,
    onOpenLicenses: () -> Unit,
    onCheckForUpdates: () -> Unit,
    initialTab: Int = 0,
    notify: UpdateNotifyUi = UpdateNotifyUi(),
    install: UpdateInstallState = UpdateInstallState.Idle,
    updateActions: UpdateActions = UpdateActions(),
    onOpenAppearance: () -> Unit = {}
) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    val colors = LocalELFTraceColors.current
    fun openLink(url: String) {
        openSafeLink(
            url = url,
            openUri = uriHandler::openUri,
            onRejected = {
                Messages.show("This link cannot be opened")
            },
            onFailed = {
                Messages.show("No app can open links")
            }
        )
    }
    Dialog(onDismissRequest = onDismiss) {
        Card(
            colors = CardDefaults.cardColors(containerColor = colors.surface),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            SettingsSheet(
                versionName = versionName,
                versionCode = versionCode,
                isDark = isDark,
                mcpRunning = mcpRunning,
                updateState = updateState,
                onToggleTheme = onToggleTheme,
                onOpenMcp = onOpenMcp,
                onOpenLicenses = onOpenLicenses,
                onCheckForUpdates = onCheckForUpdates,
                onOpenLink = ::openLink,
                onClose = onDismiss,
                initialTab = initialTab,
                notify = notify,
                install = install,
                updateActions = updateActions,
                onOpenAppearance = onOpenAppearance
            )
        }
    }
}

/** The sheet body without its window, so it can be rendered on the JVM. */
@Composable
internal fun SettingsSheet(
    versionName: String,
    versionCode: Int,
    isDark: Boolean,
    mcpRunning: Boolean,
    updateState: UpdateCheckState,
    onToggleTheme: () -> Unit,
    onOpenMcp: () -> Unit,
    onOpenLicenses: () -> Unit,
    onCheckForUpdates: () -> Unit,
    onOpenLink: (String) -> Unit,
    onClose: () -> Unit,
    initialTab: Int = 0,
    notify: UpdateNotifyUi = UpdateNotifyUi(),
    install: UpdateInstallState = UpdateInstallState.Idle,
    updateActions: UpdateActions = UpdateActions(),
    onOpenAppearance: () -> Unit = {}
) {
    val colors = LocalELFTraceColors.current
    var tab by rememberSaveable { mutableIntStateOf(initialTab.coerceIn(0, 2)) }
    Column(Modifier.fillMaxWidth().padding(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 10.dp)) {
        Text(
            tr("Settings"),
            color = colors.textPrimary,
            fontSize = 17.sp,
            fontWeight = FontWeight.Bold, modifier = Modifier.heading()
        )
        Spacer(Modifier.height(4.dp))
        Text(
            "Appearance, updates and app information.",
            color = colors.textSecondary,
            fontSize = 12.sp,
            lineHeight = 16.sp
        )
        Spacer(Modifier.height(12.dp))
        SegmentedTabs(
            labels = listOf(tr("General"), tr("Updates"), tr("About")),
            selected = tab,
            onSelect = { tab = it },
            minTabHeight = 48.dp
        )
        Spacer(Modifier.height(12.dp))
        key(tab) {
            val scrollState = rememberScrollState()
            Column(
                modifier = Modifier
                    .weight(1f, fill = false)
                    .fillMaxWidth()
                    .verticalScroll(scrollState)
            ) {
                when (tab) {
                    0 -> GeneralTab(
                        isDark = isDark,
                        mcpRunning = mcpRunning,
                        onToggleTheme = onToggleTheme,
                        onOpenMcp = onOpenMcp,
                        onOpenAppearance = onOpenAppearance
                    )
                    1 -> UpdatesTab(
                        versionName = versionName,
                        versionCode = versionCode,
                        state = updateState,
                        onCheckForUpdates = onCheckForUpdates,
                        onOpenLink = onOpenLink,
                        notify = notify,
                        install = install,
                        actions = updateActions
                    )
                    else -> AboutTab(
                        versionName = versionName,
                        versionCode = versionCode,
                        onOpenLicenses = onOpenLicenses,
                        onOpenLink = onOpenLink
                    )
                }
            }
        }
        DialogFooter {
            DialogCloseButton(onClick = onClose)
        }
    }
}

@Composable
private fun GeneralTab(
    isDark: Boolean,
    mcpRunning: Boolean,
    onToggleTheme: () -> Unit,
    onOpenMcp: () -> Unit,
    onOpenAppearance: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column {
        SettingRow(
            title = tr("Dark theme"),
            subtitle = "Use the dark color scheme.",
            leading = {
                ThemeToggleIcon(
                    isDark = isDark,
                    tint = if (isDark) Color(0xFFFFD54F) else colors.textSecondary
                )
            },
            trailing = {
                ThemedSwitch(checked = isDark)
            },
            toggle = isDark,
            onToggle = onToggleTheme
        )
        SettingRow(
            title = tr("Appearance"),
            subtitle = "Theme, colors, text size, code font and language",
            leading = {
                Icon(
                    Icons.Default.Palette,
                    contentDescription = null,
                    tint = colors.textSecondary,
                    modifier = Modifier.size(20.dp)
                )
            },
            trailing = {
                Icon(
                    Icons.Default.ChevronRight,
                    contentDescription = null,
                    tint = colors.textSecondary,
                    modifier = Modifier.size(18.dp)
                )
            },
            onClick = onOpenAppearance,
            onClickLabel = "Open Appearance"
        )
        SettingRow(
            title = tr("MCP Server"),
            subtitle = if (mcpRunning) {
                "Running — port, token and home folder"
            } else {
                "Off — port, token and home folder"
            },
            leading = {
                McpServerIcon(if (mcpRunning) colors.address else colors.textSecondary)
            },
            trailing = {
                Icon(
                    Icons.Default.ChevronRight,
                    contentDescription = null,
                    tint = colors.textSecondary,
                    modifier = Modifier.size(18.dp)
                )
            },
            onClick = onOpenMcp,
            onClickLabel = "Open MCP Server"
        )
    }
}

@Composable
private fun UpdatesTab(
    versionName: String,
    versionCode: Int,
    state: UpdateCheckState,
    onCheckForUpdates: () -> Unit,
    onOpenLink: (url: String) -> Unit,
    notify: UpdateNotifyUi,
    install: UpdateInstallState,
    actions: UpdateActions
) {
    val colors = LocalELFTraceColors.current
    Column {
        Eyebrow("INSTALLED VERSION")
        Spacer(Modifier.height(2.dp))
        Text(
            "$versionName ($versionCode)",
            color = colors.textPrimary,
            fontFamily = FontFamily.Monospace,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold
        )
        Spacer(Modifier.height(10.dp))
        DialogPrimaryButton(
            label = when (state) {
                is UpdateCheckState.Checking -> "Checking…"
                is UpdateCheckState.Failed -> "Try again"
                else -> "Check for updates"
            },
            onClick = onCheckForUpdates,
            // A new check while an update downloads would hide its progress.
            enabled = state !is UpdateCheckState.Checking && !installRunning(install)
        )
        Spacer(Modifier.height(12.dp))
        Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
            when (state) {
                UpdateCheckState.Idle -> Text(
                    if (notify.enabled) {
                        "Check GitHub Releases for a newer version now. The background check " +
                            "below also contacts GitHub."
                    } else {
                        "Check GitHub Releases for a newer version. ELFTrace contacts GitHub " +
                            "only when you tap it."
                    },
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                UpdateCheckState.Checking -> Text(
                    "Checking GitHub Releases…",
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                is UpdateCheckState.UpToDate -> {
                    val same = state.latest == AppUpdateChecker.versionOfTag(state.current)
                    Text(
                        if (same) {
                            "ELFTrace ${state.current} is the latest release."
                        } else {
                            "No newer release found. GitHub's latest is ${state.latest}; " +
                                "you have ${state.current}."
                        },
                        color = colors.address,
                        fontSize = 11.5.sp,
                        lineHeight = 16.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
                is UpdateCheckState.Available -> {
                    Text(
                        "Version ${state.release.version} is available — you have ${state.current}.",
                        color = colors.primary,
                        fontSize = 11.5.sp,
                        lineHeight = 16.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(4.dp))
                    if (state.release.installable) {
                        InstallUpdate(release = state.release, install = install, actions = actions)
                    } else {
                        Text(
                            "Open the release page to download the APK and read what changed.",
                            color = colors.textSecondary,
                            fontSize = 11.5.sp,
                            lineHeight = 16.sp
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    LinkRow(
                        label = tr("Release %s on GitHub", state.release.version),
                        note = "Download and release notes",
                        onClick = { onOpenLink(state.release.htmlUrl) }
                    )
                }
                is UpdateCheckState.Failed -> Text(
                    "Could not check for updates: ${state.message}",
                    color = colors.fault,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        UpdateNotifications(notify = notify, actions = actions)
        Spacer(Modifier.height(14.dp))
        Eyebrow("LINKS")
        LinkRow(
            label = "Changelog",
            note = "What changed in each version",
            onClick = { onOpenLink(AppLinks.changelog(versionName)) }
        )
        LinkRow(
            label = "Releases on GitHub",
            note = "Every release and its notes",
            onClick = { onOpenLink(AppLinks.RELEASES) }
        )
        LinkRow(
            label = "Reverse Engineering Discussion",
            note = "Telegram group",
            onClick = { onOpenLink(AppLinks.TELEGRAM) }
        )
    }
}

/** Download, proof and Android's install question for a newer release. */
@Composable
private fun InstallUpdate(
    release: ReleaseInfo,
    install: UpdateInstallState,
    actions: UpdateActions
) {
    val colors = LocalELFTraceColors.current
    val size = release.apk?.size ?: 0L
    // The state of another version (a check that found a newer one meanwhile) does not apply.
    val current = install.takeIf { installVersion(it) == release.version } ?: UpdateInstallState.Idle
    Column(Modifier.fillMaxWidth()) {
        when (current) {
            UpdateInstallState.Idle -> {
                Text(
                    "ELFTrace downloads it from GitHub, checks it against the release's SHA256SUMS " +
                        "and the installed app's signature, then Android asks you to install it.",
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                Spacer(Modifier.height(8.dp))
                DialogPrimaryButton(
                    label = tr("Download and install (%s)", megabytes(size)),
                    onClick = { actions.onInstall(release) }
                )
            }
            is UpdateInstallState.Downloading -> {
                val total = current.total.takeIf { it > 0 } ?: size
                if (total > 0) {
                    LinearProgressIndicator(
                        progress = { (current.received.toFloat() / total).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                        color = colors.primary,
                        trackColor = colors.border
                    )
                } else {
                    LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.primary, trackColor = colors.border)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "Downloading… ${megabytes(current.received)} of ${megabytes(total)}",
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                Spacer(Modifier.height(8.dp))
                DialogSecondaryButton(label = "Cancel download", onClick = actions.onCancelInstall)
            }
            is UpdateInstallState.Verifying -> {
                LinearProgressIndicator(Modifier.fillMaxWidth(), color = colors.primary, trackColor = colors.border)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Checking the hash and the signature…",
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
            }
            is UpdateInstallState.NeedsPermission -> {
                Text(
                    if (current.allowed) {
                        "The download is verified, and ELFTrace may install it now."
                    } else {
                        "The download is verified. Android needs you to allow ELFTrace to install " +
                            "apps: tap Allow, turn on Install unknown apps and come back."
                    },
                    color = colors.textSecondary,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                Spacer(Modifier.height(8.dp))
                // One button, the next step, filled: an outlined one reads as switched off.
                if (current.allowed) {
                    DialogPrimaryButton(label = "Install", onClick = { actions.onInstall(release) })
                } else {
                    DialogPrimaryButton(label = "Allow", onClick = actions.onAllowInstalls)
                }
            }
            is UpdateInstallState.Installing -> {
                Text(
                    "Verified. Android is asking you to install version ${current.version}; " +
                        "ELFTrace closes while it updates. If you see no question, ask again.",
                    color = colors.address,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp,
                    fontWeight = FontWeight.Medium
                )
                Spacer(Modifier.height(8.dp))
                Row {
                    DialogSecondaryButton(label = "Cancel", onClick = actions.onCancelInstall)
                    Spacer(Modifier.width(8.dp))
                    DialogPrimaryButton(label = "Ask again", onClick = { actions.onAskAgain(release) })
                }
            }
            is UpdateInstallState.Installed -> Text(
                "Version ${current.version} is installed. Open ELFTrace again to use it.",
                color = colors.address,
                fontSize = 11.5.sp,
                lineHeight = 16.sp,
                fontWeight = FontWeight.Medium
            )
            is UpdateInstallState.Failed -> {
                Text(
                    "Could not install the update: ${current.message}",
                    color = colors.fault,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                Spacer(Modifier.height(8.dp))
                DialogPrimaryButton(label = "Try again", onClick = { actions.onInstall(release) })
            }
        }
    }
}

private fun installRunning(state: UpdateInstallState): Boolean =
    state is UpdateInstallState.Downloading ||
        state is UpdateInstallState.Verifying

private fun installVersion(state: UpdateInstallState): String? = when (state) {
    UpdateInstallState.Idle -> null
    is UpdateInstallState.Downloading -> state.version
    is UpdateInstallState.Verifying -> state.version
    is UpdateInstallState.NeedsPermission -> state.version
    is UpdateInstallState.Installing -> state.version
    is UpdateInstallState.Installed -> state.version
    is UpdateInstallState.Failed -> state.version
}

/** "15.4 MB", with one decimal, for sizes the size of an APK. */
internal fun megabytes(bytes: Long): String =
    String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))

/** The opt-in switch for update notifications, how often, and what the last check found. */
@Composable
private fun UpdateNotifications(notify: UpdateNotifyUi, actions: UpdateActions) {
    val colors = LocalELFTraceColors.current
    Column {
        Eyebrow("NOTIFICATIONS")
        SettingRow(
            title = "Notify me about new versions",
            subtitle = "Checks GitHub Releases in the background and posts a notification once " +
                "for each new version. Off by default.",
            trailing = { ThemedSwitch(checked = notify.enabled) },
            toggle = notify.enabled,
            onToggle = { actions.onSetNotify(!notify.enabled) }
        )
        if (notify.enabled) {
            Text(tr("How often"), color = colors.textSecondary, fontSize = 11.sp)
            Spacer(Modifier.height(4.dp))
            val intervals = UpdateInterval.entries
            SegmentedTabs(
                labels = intervals.map { it.label },
                selected = intervals.indexOf(notify.interval),
                onSelect = { actions.onSetInterval(intervals[it]) },
                minTabHeight = 48.dp
            )
            Spacer(Modifier.height(6.dp))
            Text(
                if (notify.interval == UpdateInterval.Daily) {
                    "Daily looks about every ${UpdateInterval.Daily.periodHours} hours, so you hear of a " +
                        "release the same day. Android picks the moment, and can put it off to save battery."
                } else {
                    "Android picks the moment, when the phone is online, and can put it off to save battery."
                },
                color = colors.textSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                notify.lastCheck?.let { last ->
                    "Last background check: ${
                        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                            .format(Date(last.atMillis))
                    } — ${last.outcome}"
                } ?: "No background check has run yet.",
                color = colors.textSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
            if (notify.blocked) {
                Spacer(Modifier.height(6.dp))
                Text(
                    "Android is not showing ELFTrace's notifications, so you would not see one.",
                    color = colors.fault,
                    fontSize = 11.5.sp,
                    lineHeight = 16.sp
                )
                LinkRow(
                    label = "Notification settings",
                    note = "Allow ELFTrace's notifications in Android",
                    external = false,
                    onClick = actions.onOpenNotificationSettings
                )
            }
        }
    }
}

@Composable
private fun AboutTab(
    versionName: String,
    versionCode: Int,
    onOpenLicenses: () -> Unit,
    onOpenLink: (url: String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column {
        Text(
            buildAnnotatedString {
                withStyle(SpanStyle(color = colors.primary)) { append("ELF") }
                withStyle(SpanStyle(color = colors.textPrimary)) { append("Trace") }
            },
            fontFamily = FontFamily.Monospace,
            fontSize = 20.sp,
            lineHeight = 22.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.2.sp
        )
        Spacer(Modifier.height(2.dp))
        Text(
            tr("Bytecode & ELF"),
            color = colors.textSecondary,
            fontFamily = FontFamily.Monospace,
            fontSize = SmallText,
            lineHeight = 11.sp,
            letterSpacing = 0.4.sp
        )
        Spacer(Modifier.height(10.dp))
        Text(
            "ELFTrace analyzes ELF libraries, APK/DEX packages and Hermes bundles on Android. " +
                "It disassembles, decompiles, emulates, searches and patches, and can serve the " +
                "same engine to AI clients over MCP.",
            color = colors.textSecondary,
            fontSize = 11.5.sp,
            lineHeight = 16.sp
        )
        Spacer(Modifier.height(8.dp))
        Text(
            tr("Version %s (%s)", versionName, versionCode),
            color = colors.textSecondary,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp
        )
        Spacer(Modifier.height(12.dp))
        Eyebrow("DOCUMENTS & CODE")
        LinkRow(
            label = "Documentation",
            note = "Guides for APK/DEX, ELF, Hermes and MCP",
            onClick = { onOpenLink(AppLinks.documentation(versionName)) }
        )
        LinkRow(
            label = "Source code",
            note = "github.com/FlyPhantomFly/elftrace",
            onClick = { onOpenLink(AppLinks.REPOSITORY) }
        )
        LinkRow(
            label = "Changelog",
            note = "What changed in each version",
            onClick = { onOpenLink(AppLinks.changelog(versionName)) }
        )
        LinkRow(
            label = "Issues",
            note = "Report a bug or request a feature",
            onClick = { onOpenLink(AppLinks.ISSUES) }
        )
        LinkRow(
            label = "Licenses",
            note = "Open-source components in this build",
            external = false,
            onClick = onOpenLicenses
        )
    }
}

@Composable
private fun SettingRow(
    title: String,
    subtitle: String,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null,
    onClickLabel: String? = null,
    toggle: Boolean? = null,
    onToggle: (() -> Unit)? = null
) {
    val colors = LocalELFTraceColors.current
    val action = when {
        toggle != null ->
            Modifier
                .clip(RoundedCornerShape(8.dp))
                .toggleable(
                    value = toggle,
                    role = Role.Switch,
                    onValueChange = { if (it != toggle) onToggle?.invoke() }
                )
        onClick != null ->
            Modifier
                .clip(RoundedCornerShape(8.dp))
                .clickable(onClickLabel = onClickLabel, onClick = onClick)
        else -> Modifier
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = rowHeight())
            .then(action)
            .padding(vertical = if (LocalCompactRows.current) 6.dp else 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (leading != null) {
            Box(Modifier.size(20.dp), contentAlignment = Alignment.Center) { leading() }
            Spacer(Modifier.width(12.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(
                tr(title),
                color = colors.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(2.dp))
            Text(
                tr(subtitle),
                color = colors.textSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
        }
        if (trailing != null) {
            Spacer(Modifier.width(8.dp))
            Box(contentAlignment = Alignment.Center) { trailing() }
        }
    }
}

@Composable
private fun LinkRow(
    label: String,
    note: String,
    external: Boolean = true,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    FlatRow(
        onClick = onClick,
        onClickLabel = if (external) "Open $label" else label
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                tr(label),
                color = colors.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(2.dp))
            Text(
                tr(note),
                color = colors.textSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
        }
        Spacer(Modifier.width(8.dp))
        Icon(
            if (external) Icons.AutoMirrored.Rounded.OpenInNew else Icons.Default.ChevronRight,
            contentDescription = null,
            tint = colors.primary,
            modifier = Modifier.size(16.dp)
        )
    }
}

/**
 * Opens [url] in a browser only when it is an ordinary https address, so a
 * malformed release reply can never hand a file or intent URL to another app.
 */
internal fun openSafeLink(
    url: String,
    openUri: (String) -> Unit,
    onRejected: () -> Unit,
    onFailed: () -> Unit
) {
    if (!AppLinks.isHttps(url)) {
        onRejected()
        return
    }
    try {
        openUri(url)
    } catch (_: Exception) {
        onFailed()
    }
}
