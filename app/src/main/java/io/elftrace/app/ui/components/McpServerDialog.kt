package io.elftrace.app.ui.components

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.core.net.toUri
import io.elftrace.app.core.McpServer
import io.elftrace.app.core.McpServerService
import io.elftrace.app.core.Messages
import io.elftrace.app.core.models.McpActivity
import io.elftrace.app.ui.theme.*
import io.elftrace.app.ui.theme.tapTarget
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * MCP server toggle: switch and client URLs, plus a settings panel that holds
 * the port, the access token, the token switch and the home folder.
 *
 * Copied from MT Manager's shape — a switch you flip in the app, an address to
 * paste into the client, and a secret the client may be required to send. The
 * server asks for the token and binds loopback unless the Settings panel says
 * otherwise; `0.0.0.0` needs the token.
 * The home folder is the one tree the AI may read and write: the engine denies
 * every path outside it, and shared storage needs the all-files grant.
 */
@Composable
fun McpServerDialog(
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val scope = rememberCoroutineScope()

    val running by McpServer.runningState.collectAsState()
    var url by remember { mutableStateOf(McpServer.clientUrl(context)) }
    // Saved setting, not the switch being edited: it says what the running
    // listener accepts.
    var lanOpen by remember { mutableStateOf(McpServer.lanEnabled(context)) }
    var token by remember { mutableStateOf(McpServer.token(context)) }

    var showSettings by remember { mutableStateOf(false) }
    var portText by remember { mutableStateOf(McpServer.port(context).toString()) }
    var tokenRequired by remember { mutableStateOf(McpServer.tokenRequired(context)) }
    var lanWanted by remember { mutableStateOf(McpServer.lanEnabled(context)) }
    var readOnly by remember { mutableStateOf(McpServer.readOnly(context)) }
    var portError by remember { mutableStateOf(false) }
    var homeText by remember { mutableStateOf(McpServer.homeFolder(context)) }
    var homeError by remember { mutableStateOf(false) }
    var allFilesGranted by remember { mutableStateOf(McpServer.hasAllFilesAccess(context)) }
    var batteryExempt by remember {
        mutableStateOf(
            (context.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager)
                .isIgnoringBatteryOptimizations(context.packageName)
        )
    }

    fun refresh() {
        url = McpServer.clientUrl(context)
        lanOpen = McpServer.lanEnabled(context)
        token = McpServer.token(context)
        portText = McpServer.port(context).toString()
        tokenRequired = McpServer.tokenRequired(context)
        lanWanted = McpServer.lanEnabled(context)
        readOnly = McpServer.readOnly(context)
        homeText = McpServer.homeFolder(context)
        allFilesGranted = McpServer.hasAllFilesAccess(context)
        batteryExempt =
            (context.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager)
                .isIgnoringBatteryOptimizations(context.packageName)
    }

    /**
     * Waits until the server reports [up], a start fails or ten seconds pass
     * (the first start after an update unpacks the decompiler's data), and
     * returns whether it got there.
     */
    suspend fun awaitRunning(up: Boolean): Boolean {
        repeat(200) {
            if (McpServer.isRunning() == up) return true
            if (up && McpServer.lastStartError != null) return false
            delay(50)
        }
        return McpServer.isRunning() == up
    }

    LaunchedEffect(Unit) { McpServer.syncRunning() }

    fun enableServer() {
        // Respond at once; the service corrects this as soon as it binds (and
        // puts it back to false if the bind failed).
        McpServer.publishStartError(null)
        McpServer.publishRunning(true)
        McpServerService.start(context, McpServer.port(context))
        scope.launch {
            val up = awaitRunning(true)
            McpServer.publishRunning(up)
            refresh()
            if (!up) {
                val detail = McpServer.lastStartError
                val message = if (detail.isNullOrBlank()) {
                    "MCP server failed to start"
                } else {
                    "MCP server failed to start: $detail"
                }
                Messages.show(message)
            }
        }
    }

    /**
     * Replaces the access token. A running listener that demands the token is
     * restarted at once, so the old token stops working now rather than at
     * the next restart; open MCP sessions stay (the engine keeps them).
     */
    fun rotateToken() {
        token = McpServer.regenerateToken(context)
        if (running && McpServer.tokenRequired(context)) {
            McpServer.publishStartError(null)
            McpServerService.start(context, McpServer.port(context))
            scope.launch {
                val up = awaitRunning(true)
                McpServer.publishRunning(up)
                val message = if (up) {
                    "New token active — update your MCP clients"
                } else {
                    "MCP server failed to restart: ${McpServer.lastStartError.orEmpty()}"
                }
                Messages.show(message)
            }
        } else {
            Messages.show("New token saved")
        }
    }

    fun applySettings() {
        val port = portText.trim().toIntOrNull()
        val home = McpServer.normalizeHomeFolder(homeText)
        var invalid = false
        if (port == null || !McpServer.isValidPort(port)) {
            portError = true
            invalid = true
        }
        if (!McpServer.isValidHomeFolder(home)) {
            homeError = true
            invalid = true
        }
        if (invalid) return
        val restart = running &&
            (
                port != McpServer.port(context) ||
                    tokenRequired != McpServer.tokenRequired(context) ||
                    (tokenRequired && lanWanted) != McpServer.lanEnabled(context) ||
                    home != McpServer.homeFolder(context)
                )
        McpServer.setPort(context, port!!)
        McpServer.setTokenRequired(context, tokenRequired)
        McpServer.setLanEnabled(context, tokenRequired && lanWanted)
        McpServer.setReadOnly(context, readOnly)
        McpServer.setHomeFolder(context, home)
        refresh()
        if (restart) {
            // start_server stops (and joins) the previous listener and rebinds
            // on the new port (or token) itself, so the service is only nudged:
            // stopping it first would let its own teardown kill the fresh
            // listener.
            McpServer.publishStartError(null)
            McpServerService.start(context, McpServer.port(context))
            scope.launch {
                val up = awaitRunning(true)
                McpServer.publishRunning(up)
                refresh()
                val detail = McpServer.lastStartError
                val message = when {
                    up -> "Saved — server restarted"
                    detail.isNullOrBlank() -> "MCP server failed to start"
                    else -> "MCP server failed to start: $detail"
                }
                Messages.show(message)
            }
        } else {
            Messages.show("Settings saved")
        }
        showSettings = false
    }

    val allFilesLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { allFilesGranted = McpServer.hasAllFilesAccess(context) }

    val storagePermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { allFilesGranted = McpServer.hasAllFilesAccess(context) }

    // Android 17 asks before the server may accept connections from other
    // devices. A refused request leaves the switch off and says why.
    val localNetworkPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        lanWanted = granted
        if (!granted) {
            Messages.show("Local network access was not granted")
        }
    }

    @SuppressLint("InlinedApi")
    fun changeLanWanted(wanted: Boolean) {
        when {
            !wanted -> lanWanted = false
            McpServer.needsLocalNetworkPermission() &&
                !McpServer.hasLocalNetworkPermission(context) ->
                localNetworkPermission.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
            else -> lanWanted = true
        }
    }

    // Battery optimization exempts the dataSync foreground service from being
    // frozen when the screen is off, so the MCP server keeps answering while
    // the AI client works. The system dialog is the only way to ask.
    val batteryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        batteryExempt =
            (context.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager)
                .isIgnoringBatteryOptimizations(context.packageName)
    }

    // The server has to keep answering with the screen off, and ELFTrace is
    // installed from GitHub releases, where the Play Store rule does not apply.
    @SuppressLint("BatteryLife")
    fun requestBatteryExemption() {
        val power = context.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager
        if (power.isIgnoringBatteryOptimizations(context.packageName)) {
            Messages.show("Battery optimization is already off for ELFTrace")
            batteryExempt = true
            return
        }
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            "package:${context.packageName}".toUri()
        )
        try {
            batteryLauncher.launch(direct)
        } catch (_: ActivityNotFoundException) {
            batteryLauncher.launch(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }
    }

    /**
     * Shared storage needs the all-files grant before the AI can open the home
     * folder. Android 11+ has no runtime dialog for it: the system screen for
     * this app is the only way to grant it.
     */
    fun requestAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val appScreen = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                "package:${context.packageName}".toUri()
            )
            try {
                allFilesLauncher.launch(appScreen)
            } catch (_: ActivityNotFoundException) {
                allFilesLauncher.launch(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
            }
        } else {
            storagePermission.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
        }
    }

    val notificationPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { enableServer() }

    fun toggle(on: Boolean) {
        if (!on) {
            // stop() publishes false before the teardown, so the switch flips
            // immediately; if the listener somehow outlived the service, put
            // the truth back once the stop has had its moment.
            McpServerService.stop(context)
            scope.launch {
                if (!awaitRunning(false)) McpServer.publishRunning(true)
            }
            return
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            enableServer()
        }
    }

    Dialog(onDismissRequest = onDismiss) {
        Card(
            colors = CardDefaults.cardColors(containerColor = colors.surface),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight())
        ) {
            Column(
                Modifier
                    .padding(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 10.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                Text(
                    tr(if (showSettings) "MCP Settings" else "MCP Server"),
                    color = colors.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    if (showSettings) {
                        "Port, home folder and access control for the MCP server."
                    } else {
                        "Let an AI agent call ELFTrace tools through the Model Context Protocol."
                    },
                    color = colors.textSecondary, fontSize = 12.sp, lineHeight = 16.sp
                )
                Spacer(Modifier.height(14.dp))

                if (showSettings) {
                    SettingsBody(
                        portText = portText,
                        portError = portError,
                        token = token,
                        tokenRequired = tokenRequired,
                        lanWanted = lanWanted,
                        readOnly = readOnly,
                        homeText = homeText,
                        homeError = homeError,
                        allFilesGranted = allFilesGranted,
                        batteryExempt = batteryExempt,
                        onPortChange = { input ->
                            portText = input.filter(Char::isDigit).take(5)
                            portError = false
                        },
                        onTokenRequiredChange = { tokenRequired = it },
                        onLanWantedChange = { changeLanWanted(it) },
                        onReadOnlyChange = { readOnly = it },
                        onRotateToken = { rotateToken() },
                        onHomeChange = { input ->
                            homeText = input
                            homeError = false
                        },
                        onRequestAllFiles = { requestAllFilesAccess() },
                        onRequestBatteryExemption = { requestBatteryExemption() }
                    )
                } else {
                    ServerBody(
                        running = running,
                        url = url,
                        lanOpen = lanOpen,
                        token = token.takeIf { McpServer.tokenRequired(context) },
                        onToggle = { toggle(it) }
                    )
                }

                DialogFooter {
                    if (showSettings) {
                        DialogSecondaryButton(label = "Cancel", onClick = { showSettings = false })
                        Spacer(Modifier.width(8.dp))
                        DialogPrimaryButton(label = "Save", onClick = { applySettings() })
                    } else {
                        DialogSecondaryButton(label = "Settings", onClick = { showSettings = true })
                        Spacer(Modifier.width(8.dp))
                        DialogCloseButton(onClick = onDismiss)
                    }
                }
            }
        }
    }
}

@Composable
private fun ServerBody(
    running: Boolean,
    url: String,
    lanOpen: Boolean,
    token: String?,
    onToggle: (Boolean) -> Unit
) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current

    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(
                tr(if (running) "Server running" else "Server off"),
                color = if (running) GreenAccent else colors.textSecondary,
                fontSize = 13.sp, fontWeight = FontWeight.SemiBold
            )
            Text(
                when {
                    !running -> tr("Turn on to accept connections")
                    lanOpen -> "Listening on all interfaces, token required"
                    token != null -> "Listening on this phone only (USB: adb forward), token required"
                    else -> "Listening on this phone only (USB: adb forward). No token: every app on this phone can use it"
                },
                color = colors.textSecondary, fontSize = 11.sp
            )
        }
        ThemedSwitch(checked = running, onCheckedChange = onToggle)
    }

    if (running) {
        Spacer(Modifier.height(14.dp))
        EndpointRow(
            label = "Local address",
            value = McpServer.localUrl(context),
            onCopied = {
                copyToClipboard(context, McpServer.localUrl(context))
                Messages.show("URL copied")
            }
        )
        if (lanOpen) {
            EndpointRow(
                label = "LAN address",
                value = url,
                onCopied = {
                    copyToClipboard(context, url)
                    Messages.show("URL copied")
                }
            )
        }
        if (token != null) {
            EndpointRow(
                label = "Access token (header Authorization: Bearer <token>)",
                value = token,
                onCopied = {
                    copyToClipboard(context, token)
                    Messages.show("Token copied")
                }
            )
        }
        Spacer(Modifier.height(10.dp))
        val config = McpServer.clientConfigJson(url, token)
        FieldLabel("Client config")
        CopyRow(
            value = config,
            monospace = true,
            maxLines = 16,
            onCopied = {
                copyToClipboard(context, config)
                Messages.show("Client config copied")
            }
        )
        ActivitySection()
    }
}

/**
 * What the server is doing: each running tool call with its elapsed time and
 * progress, and the files the MCP sessions hold. Polled once a second while
 * the dialog shows it, so a long decompile is visibly alive (or visibly stuck
 * on a busy file) instead of looking like a hung client.
 */
@Composable
private fun ActivitySection() {
    val colors = LocalELFTraceColors.current
    var activity by remember { mutableStateOf(McpActivity()) }
    LaunchedEffect(Unit) {
        while (true) {
            activity = withContext(Dispatchers.IO) { McpServer.activity() }
            delay(1000)
        }
    }
    Spacer(Modifier.height(10.dp))
    FieldLabel("Activity")
    Spacer(Modifier.height(4.dp))
    if (activity.running.isEmpty()) {
        Text(tr("Idle"), color = colors.textSecondary, fontSize = 11.sp)
    } else {
        activity.running.forEach { call ->
            Text(
                call.label(),
                color = colors.textPrimary, fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1, overflow = TextOverflow.Ellipsis
            )
        }
    }
    if (activity.open_files.isNotEmpty()) {
        Spacer(Modifier.height(4.dp))
        val files = activity.open_files.joinToString(", ") { file ->
            file.busy_with?.let { "${file.name} ($it, ${file.busy_seconds ?: 0}s)" } ?: file.name
        }
        Text(
            "Open sessions: $files",
            color = colors.textSecondary, fontSize = SmallText, lineHeight = 14.sp,
            maxLines = 3, overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun SettingsBody(
    portText: String,
    portError: Boolean,
    token: String,
    tokenRequired: Boolean,
    lanWanted: Boolean,
    readOnly: Boolean,
    homeText: String,
    homeError: Boolean,
    allFilesGranted: Boolean,
    batteryExempt: Boolean,
    onPortChange: (String) -> Unit,
    onTokenRequiredChange: (Boolean) -> Unit,
    onLanWantedChange: (Boolean) -> Unit,
    onReadOnlyChange: (Boolean) -> Unit,
    onRotateToken: () -> Unit,
    onHomeChange: (String) -> Unit,
    onRequestAllFiles: () -> Unit,
    onRequestBatteryExemption: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current

    FieldLabel("Port")
    Spacer(Modifier.height(4.dp))
    OutlinedTextField(
        value = portText,
        onValueChange = onPortChange,
        singleLine = true,
        isError = portError,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        textStyle = LocalTextStyle.current.copy(
            fontFamily = FontFamily.Monospace, fontSize = 13.sp
        ),
        modifier = Modifier
            .fillMaxWidth()
            .height(fieldHeight()),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.primary,
            unfocusedBorderColor = colors.border,
            focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary,
            cursorColor = colors.primary
        )
    )
    Text(
        if (portError) {
            "Enter a port from ${McpServer.MIN_PORT} to ${McpServer.MAX_PORT}"
        } else {
            "Available range ${McpServer.MIN_PORT}–${McpServer.MAX_PORT}"
        },
        color = if (portError) RedAccent else colors.textSecondary,
        fontSize = SmallText, modifier = Modifier.padding(top = 4.dp)
    )
    Spacer(Modifier.height(12.dp))
    FieldLabel("Access mode")
    Spacer(Modifier.height(4.dp))
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        ChoiceChip(
            label = "Read only",
            selected = readOnly,
            onClick = { onReadOnlyChange(true) }
        )
        ChoiceChip(
            label = "Read & write",
            selected = !readOnly,
            onClick = { onReadOnlyChange(false) }
        )
    }
    Spacer(Modifier.height(4.dp))
    Text(
        if (readOnly) {
            "Read only: analysis, decompile, strings, deobfuscation scan and emulation are allowed; patch, save, rename, rebuild, plugin install and other write tools are refused."
        } else {
            "Read & write: the AI client can patch, rename, save, rebuild APKs, install plugins and run write tools inside the home folder."
        },
        color = if (readOnly) colors.address else colors.textSecondary,
        fontSize = SmallText, lineHeight = 14.sp
    )
    Spacer(Modifier.height(12.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
            tr("Require token"),
            color = colors.textPrimary, fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.weight(1f)
        )
        ThemedSwitch(checked = tokenRequired, onCheckedChange = onTokenRequiredChange)
    }
    Spacer(Modifier.height(4.dp))
    Text(
        "MCP clients send this token to connect. Without it every app on this phone " +
            "can read and write the home folder while the server runs. " +
            "Paste the token directly into the client's Token field, or send the " +
            "header Authorization: Bearer <token>.",
        color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
    )
    if (tokenRequired) {
        Spacer(Modifier.height(12.dp))
        FieldLabel("Token")
        CopyRow(
            value = token,
            monospace = true,
            maxLines = 3,
            onCopied = {
                copyToClipboard(context, token)
                Messages.show("Token copied")
            }
        )
        Spacer(Modifier.height(10.dp))
        FieldLabel("Authorization header")
        CopyRow(
            value = "Authorization: Bearer $token",
            monospace = true,
            maxLines = 3,
            onCopied = {
                copyToClipboard(context, "Authorization: Bearer $token")
                Messages.show("Authorization header copied")
            }
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                "Replace it if it was shared by mistake; clients then need the new one.",
                color = colors.textSecondary, fontSize = SmallText, lineHeight = 14.sp,
                modifier = Modifier.weight(1f)
            )
            Text(
                tr("NEW TOKEN"), color = colors.primary, fontSize = SmallText,
                fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp,
                modifier = Modifier
                    .tapTarget()
                    .clickable(onClick = onRotateToken)
                    .padding(horizontal = 8.dp, vertical = 6.dp)
            )
        }
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                tr("Allow other devices"),
                color = colors.textPrimary, fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f)
            )
            ThemedSwitch(checked = lanWanted, onCheckedChange = onLanWantedChange)
        }
        Spacer(Modifier.height(4.dp))
        Text(
            "Accept connections from the network, not only from this phone and USB. " +
                "The connection is not encrypted, so use it on networks you trust.",
            color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
        )
    }
    Spacer(Modifier.height(12.dp))
    // A whole server block saves clients with a JSON settings file from
    // stitching the URL and header together by hand. The port being typed is
    // the one the user is about to save, so the snippet follows it live.
    val configPort = portText.trim().toIntOrNull()?.takeIf(McpServer::isValidPort)
        ?: McpServer.port(context)
    val configUrl = McpServer.clientUrl(
        context,
        port = configPort,
        requireToken = tokenRequired,
        allowLan = tokenRequired && lanWanted
    )
    val configJson = McpServer.clientConfigJson(
        url = configUrl,
        token = if (tokenRequired) token else null
    )
    FieldLabel("Other AI clients")
    CopyRow(
        value = configJson,
        monospace = true,
        maxLines = 16,
        onCopied = {
            copyToClipboard(context, configJson)
            Messages.show("Client config copied")
        }
    )
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().padding(top = 2.dp)
    ) {
        Spacer(Modifier.weight(1f))
        Text(
            tr("COPY URL-ONLY FORM"), color = colors.primary, fontSize = SmallText,
            fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp,
            modifier = Modifier
                .tapTarget()
                .clickable {
                    val urlOnly = McpServer.clientUrlConfigJson(
                        configUrl,
                        if (tokenRequired) token else null
                    )
                    copyToClipboard(context, urlOnly)
                    Messages.show("URL config copied")
                }
                .padding(horizontal = 2.dp, vertical = 6.dp)
        )
    }
    Text(
        "Streamable HTTP config for Cursor, Cline, Gemini CLI, Cherry Studio, " +
            "VS Code Copilot and other MCP clients. Paste the URL and Bearer " +
            "token, or the full JSON, into the client's MCP settings.",
        color = colors.textSecondary, fontSize = SmallText, lineHeight = 14.sp,
        modifier = Modifier.padding(top = 4.dp)
    )
    Spacer(Modifier.height(12.dp))
    FieldLabel("Home folder")
    Spacer(Modifier.height(4.dp))
    // The grant sits in the field's trailing slot, the way COPY sits inside the
    // token box: the field is what needs the permission, and the action no
    // longer dangles under a wrapped sentence.
    val grantAction: (@Composable () -> Unit)? = if (allFilesGranted) {
        null
    } else {
        {
            Text(
                tr("GRANT"), color = colors.primary, fontSize = SmallText, fontWeight = FontWeight.Bold,
                letterSpacing = 0.5.sp,
                modifier = Modifier
                    .tapTarget()
                    .clickable(onClick = onRequestAllFiles)
                    .padding(horizontal = 8.dp, vertical = 6.dp)
            )
        }
    }
    OutlinedTextField(
        value = homeText,
        onValueChange = onHomeChange,
        singleLine = true,
        isError = homeError,
        textStyle = LocalTextStyle.current.copy(
            fontFamily = FontFamily.Monospace, fontSize = 12.sp
        ),
        trailingIcon = grantAction,
        modifier = Modifier
            .fillMaxWidth()
            .height(fieldHeight()),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.primary,
            unfocusedBorderColor = colors.border,
            focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary,
            cursorColor = colors.primary
        )
    )
    Text(
        if (homeError) {
            "Enter an absolute path without '..', e.g. ${McpServer.DEFAULT_HOME_FOLDER}"
        } else {
            "The AI can read and write here. Everything outside this folder is denied."
        },
        color = if (homeError) RedAccent else colors.textSecondary,
        fontSize = SmallText, lineHeight = 14.sp, modifier = Modifier.padding(top = 4.dp)
    )
    if (!allFilesGranted) {
        Text(
            "Shared storage needs All files access to open this folder.",
            color = colors.textSecondary, fontSize = SmallText, lineHeight = 14.sp,
            modifier = Modifier.padding(top = 4.dp)
        )
    }
    Spacer(Modifier.height(10.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            FieldLabel("Background")
            Text(
                "Keep the MCP server answering while the screen is off.",
                color = colors.textSecondary, fontSize = SmallText, lineHeight = 14.sp
            )
        }
        Text(
            if (batteryExempt) {
                "Battery optimization is already off for ELFTrace"
            } else {
                tr("BATTERY EXEMPTION")
            },
            color = if (batteryExempt) colors.textSecondary else colors.primary,
            fontSize = if (batteryExempt) SmallText else SmallText,
            fontWeight = if (batteryExempt) FontWeight.Normal else FontWeight.Bold,
            letterSpacing = if (batteryExempt) 0.sp else 0.5.sp,
            modifier = Modifier
                .tapTarget()
                .clickable(onClick = onRequestBatteryExemption)
                .padding(horizontal = 6.dp, vertical = 6.dp)
        )
    }
}

@Composable
private fun CopyRow(value: String, monospace: Boolean, maxLines: Int = 1, onCopied: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val shape = RoundedCornerShape(8.dp)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 4.dp)
            // A field inside the surface dialog: the card step reads as a
            // recessed box in both themes, so no per-theme branch is needed.
            .background(colors.card, shape)
            .border(1.dp, colors.border.copy(alpha = if (colors.isDark) 0.7f else 1f), shape)
            .padding(start = 10.dp, end = 2.dp, top = 6.dp, bottom = 6.dp)
    ) {
        Text(
            value,
            color = colors.textPrimary,
            fontSize = 11.sp,
            lineHeight = 15.sp,
            fontFamily = if (monospace) FontFamily.Monospace else null,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        Text(
            tr("COPY"), color = colors.primary, fontSize = SmallText, fontWeight = FontWeight.Bold,
            letterSpacing = 0.5.sp,
            modifier = Modifier
                .tapTarget()
                .clickable(onClick = onCopied)
                .padding(horizontal = 8.dp, vertical = 6.dp)
        )
    }
}

@Composable
private fun FieldLabel(text: String) {
    val colors = LocalELFTraceColors.current
    Text(
        tr(text).uppercase(),
        color = colors.textSecondary,
        fontSize = SmallText,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.8.sp
    )
}

@Composable
private fun EndpointRow(label: String, value: String, onCopied: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Text(
        tr(label), color = colors.textSecondary, fontSize = SmallText,
        modifier = Modifier.padding(top = 8.dp)
    )
    CopyRow(value = value, monospace = true, onCopied = onCopied)
}

private fun copyToClipboard(context: Context, text: String) {
    io.elftrace.app.core.Clipboard.copy(context, text, "ELFTrace MCP")
}

/** A text field tall enough for its text at large font sizes. */
@Composable
private fun fieldHeight(): Dp = with(LocalDensity.current) { maxOf(46.dp, 13.sp.toDp() * 2.8f) }
