package io.elftrace.app.ui.components

import android.widget.Toast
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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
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
import io.elftrace.app.ui.theme.DialogCloseButton
import io.elftrace.app.ui.theme.DialogFooter
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.SegmentedTabs
import io.elftrace.app.ui.theme.ThemedSwitch
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.viewmodel.UpdateCheckState

/**
 * The Settings dialog: the gear on the Files screen. General holds the
 * appearance switch and the MCP server; Updates checks GitHub Releases on
 * demand; About describes the app and links to its docs, code and licences.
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
    onCheckForUpdates: () -> Unit
) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    val colors = LocalELFTraceColors.current
    fun openLink(url: String) {
        openSafeLink(
            url = url,
            openUri = uriHandler::openUri,
            onRejected = {
                Toast.makeText(context, "This link cannot be opened", Toast.LENGTH_SHORT).show()
            },
            onFailed = {
                Toast.makeText(context, "No app can open links", Toast.LENGTH_SHORT).show()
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
                onClose = onDismiss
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
    onClose: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    var tab by rememberSaveable { mutableIntStateOf(0) }
    Column(Modifier.fillMaxWidth().padding(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 10.dp)) {
        Text(
            "Settings",
            color = colors.textPrimary,
            fontSize = 17.sp,
            fontWeight = FontWeight.Bold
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
            labels = listOf("General", "Updates", "About"),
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
                        onOpenMcp = onOpenMcp
                    )
                    1 -> UpdatesTab(
                        versionName = versionName,
                        versionCode = versionCode,
                        state = updateState,
                        onCheckForUpdates = onCheckForUpdates,
                        onOpenLink = onOpenLink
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
    onOpenMcp: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Column {
        SettingRow(
            title = "Dark theme",
            subtitle = "Use the dark colour scheme.",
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
            title = "MCP Server",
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
    onOpenLink: (url: String) -> Unit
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
            enabled = state !is UpdateCheckState.Checking
        )
        Spacer(Modifier.height(12.dp))
        Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
            when (state) {
                UpdateCheckState.Idle -> Text(
                    "Check GitHub Releases for a newer version. The check contacts GitHub only " +
                        "when you tap it.",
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
                    Text(
                        "Open the release page to download the APK and read what changed.",
                        color = colors.textSecondary,
                        fontSize = 11.5.sp,
                        lineHeight = 16.sp
                    )
                    Spacer(Modifier.height(4.dp))
                    LinkRow(
                        label = "Release ${state.release.version} on GitHub",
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
            "Bytecode & ELF",
            color = colors.textSecondary,
            fontFamily = FontFamily.Monospace,
            fontSize = 9.sp,
            lineHeight = 11.sp,
            letterSpacing = 0.4.sp
        )
        Spacer(Modifier.height(10.dp))
        Text(
            "ELFTrace analyses ELF libraries, APK/DEX packages and Hermes bundles on Android. " +
                "It disassembles, decompiles, emulates, searches and patches, and can serve the " +
                "same engine to AI clients over MCP.",
            color = colors.textSecondary,
            fontSize = 11.5.sp,
            lineHeight = 16.sp
        )
        Spacer(Modifier.height(8.dp))
        Text(
            "Version $versionName ($versionCode)",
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
            .heightIn(min = 48.dp)
            .then(action)
            .padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (leading != null) {
            Box(Modifier.size(20.dp), contentAlignment = Alignment.Center) { leading() }
            Spacer(Modifier.width(12.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(
                title,
                color = colors.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(Modifier.height(2.dp))
            Text(
                subtitle,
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
                label,
                color = colors.textPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(Modifier.height(2.dp))
            Text(
                note,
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
