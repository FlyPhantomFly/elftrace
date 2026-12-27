package io.elftrace.app.ui.screens

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.elftrace.app.R
import io.elftrace.app.core.McpServer
import io.elftrace.app.ui.components.McpServerDialog
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel

private enum class SettingsPage { Root, Appearance, Code, Deobf, Mcp, Ai, About, Help }

/**
 * The app's settings, as one full-screen sheet with a section list and a
 * sub-page per section. Appearance is the page the user asked for: theme
 * (Dark/Light/AMOLED/Auto), accent, text size and code font, all applied live
 * through the shared [AppearanceState] and persisted by it.
 */
@Composable
fun SettingsScreen(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val appearance = viewModel.appearance
    var page by remember { mutableStateOf(SettingsPage.Root) }
    var showMcp by remember { mutableStateOf(false) }
    var showAccentDialog by remember { mutableStateOf(false) }
    var showCustomColour by remember { mutableStateOf(false) }
    // The custom picker works in HSV: three sliders are easier to hit than a
    // hex keyboard, and the hex field mirrors them.
    // Seeded from the current accent so opening the dialog starts on it.
    val initialAccent = viewModel.customAppearance.accentColor ?: appearance.accent.color
    val initialHsv = remember {
        FloatArray(3).also { android.graphics.Color.colorToHSV(initialAccent.toArgb(), it) }
    }
    var customHue by remember { mutableStateOf(initialHsv[0]) }
    var customSat by remember { mutableStateOf(initialHsv[1]) }
    var customBright by remember { mutableStateOf(initialHsv[2]) }

    // Pick an image and take its average colour as the accent: a single pixel
    // would be noise, the average is what the picture reads as.
    val imagePicker = androidx.activity.compose.rememberLauncherForActivityResult(
        contract = androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            try {
                val bitmap = context.contentResolver.openInputStream(uri)?.use {
                    android.graphics.BitmapFactory.decodeStream(it)
                }
                if (bitmap != null) {
                    var r = 0L
                    var g = 0L
                    var b = 0L
                    var n = 0L
                    val step = (minOf(bitmap.width, bitmap.height) / 24).coerceAtLeast(1)
                    var x = 0
                    while (x < bitmap.width) {
                        var y = 0
                        while (y < bitmap.height) {
                            val pixel = bitmap.getPixel(x, y)
                            r += android.graphics.Color.red(pixel)
                            g += android.graphics.Color.green(pixel)
                            b += android.graphics.Color.blue(pixel)
                            n++
                            y += step
                        }
                        x += step
                    }
                    if (n > 0) {
                        val picked = Color(
                            android.graphics.Color.rgb((r / n).toInt(), (g / n).toInt(), (b / n).toInt())
                        )
                        viewModel.customAppearance.setAccent(picked)
                        Toast.makeText(context, "Accent picked from image", Toast.LENGTH_SHORT).show()
                    }
                }
            } catch (e: Exception) {
                Toast.makeText(context, "Cannot read image: ${e.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    // Import a font file from the phone: the copy lives in filesDir so the
    // path survives the SAF grant being revoked.
    val fontPicker = androidx.activity.compose.rememberLauncherForActivityResult(
        contract = androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let { picked ->
            try {
                val name = picked.lastPathSegment?.substringAfterLast('/') ?: "custom-font"
                val target = java.io.File(context.filesDir, "font_${name.replace(Regex("[^A-Za-z0-9._-]"), "_")}")
                context.contentResolver.openInputStream(picked)?.use { input ->
                    target.outputStream().use { output -> input.copyTo(output) }
                }
                viewModel.customAppearance.setFont(target.absolutePath, name)
                Toast.makeText(context, "Font set: $name", Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                Toast.makeText(context, "Cannot read font: ${e.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            color = colors.bg,
            modifier = Modifier.fillMaxSize()
        ) {
            Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                        .padding(horizontal = 6.dp)
                ) {
                    IconButton(
                        onClick = {
                            if (page == SettingsPage.Root) onDismiss() else page = SettingsPage.Root
                        }
                    ) {
                        Icon(
                            if (page == SettingsPage.Root) Icons.Default.Close
                            else Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = if (page == SettingsPage.Root) "Close" else "Back",
                            tint = colors.textPrimary
                        )
                    }
                    Text(
                        when (page) {
                            SettingsPage.Root -> "Settings"
                            SettingsPage.Appearance -> "Appearance"
                            SettingsPage.Code -> "Code"
                            SettingsPage.Deobf -> "Deobfuscation"
                            SettingsPage.Mcp -> "MCP Server"
                            SettingsPage.Ai -> "AI"
                            SettingsPage.About -> "About"
                            SettingsPage.Help -> "Help"
                        },
                        color = colors.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold
                    )
                }

                Column(
                    Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 14.dp, vertical = 4.dp)
                ) {
                    when (page) {
                        SettingsPage.Root -> {
                            SectionCard("Preferences") {
                                SettingsRow(Icons.Default.Palette, "Appearance", "Theme, accent, text size, code font") { page = SettingsPage.Appearance }
                                SettingsRow(Icons.Default.Code, "Code", "Syntax colours and editor behaviour") { page = SettingsPage.Code }
                                SettingsRow(Icons.Default.Build, "Deobfuscation", "Auto scan on open, automatic NOP patch") { page = SettingsPage.Deobf }
                            }
                            SectionCard("Connection") {
                                SettingsRow(Icons.Default.Dns, "MCP Server", "Token, port, home folder") { showMcp = true }
                                SettingsRow(Icons.Default.SmartToy, "AI", "Client presets and model hints") { page = SettingsPage.Ai }
                            }
                            SectionCard("Information") {
                                SettingsRow(Icons.Default.Info, "About", "Version, build and credits") { page = SettingsPage.About }
                                SettingsRow(Icons.Default.HelpOutline, "Help", "How to use each screen") { page = SettingsPage.Help }
                            }
                        }

                        SettingsPage.Appearance -> {
                            SectionTitle("Theme")
                            SegmentedChoices(
                                options = listOf("Dark", "Light", "AMOLED", "Auto"),
                                selected = when (appearance.mode) {
                                    ThemeMode.Dark -> 0
                                    ThemeMode.Light -> 1
                                    ThemeMode.Amoled -> 2
                                    ThemeMode.Auto -> 3
                                },
                                onSelect = { index ->
                                    val mode = listOf(
                                        ThemeMode.Dark, ThemeMode.Light, ThemeMode.Amoled, ThemeMode.Auto
                                    )[index]
                                    appearance.updateMode(mode)
                                    viewModel.isDarkMode.value = appearance.isDark(viewModel.isSystemDark())
                                }
                            )
                            SectionTitle("Accent colour")
                            SettingsRow(
                                Icons.Default.Palette,
                                "Accent colour",
                                viewModel.customAppearance.accentColor?.let { "Custom" }
                                    ?: "${appearance.accent.label}${if (appearance.accent == AccentPreset.Teal) " (default)" else ""}"
                            ) { showAccentDialog = true }
                            SectionTitle("Text size")
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("A", color = colors.textSecondary, fontSize = 11.sp)
                                Slider(
                                    value = appearance.textScale,
                                    onValueChange = { appearance.updateTextScale(it) },
                                    valueRange = AppearanceState.MIN_TEXT_SCALE..AppearanceState.MAX_TEXT_SCALE,
                                    steps = 6,
                                    modifier = Modifier.weight(1f).padding(horizontal = 10.dp)
                                )
                                Text("A", color = colors.textSecondary, fontSize = 20.sp)
                            }
                            Text(
                                "${(appearance.textScale * 100).toInt()}% of the system font size",
                                color = colors.textSecondary, fontSize = 11.sp
                            )
                            SectionTitle("Code font")
                            CodeFont.entries.forEach { font ->
                                ChoiceRow(
                                    label = font.label,
                                    selected = appearance.codeFont == font,
                                    fontFamily = font.family
                                ) { appearance.updateCodeFont(font) }
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth().padding(top = 6.dp)
                            ) {
                                Text(
                                    viewModel.customAppearance.fontName?.let { "Custom: $it" }
                                        ?: "Custom font",
                                    color = colors.textSecondary, fontSize = 11.sp,
                                    modifier = Modifier.weight(1f)
                                )
                                if (viewModel.customAppearance.fontPath != null) {
                                    Text(
                                        "REMOVE", color = colors.changedReg, fontSize = 9.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier
                                            .clickable { viewModel.customAppearance.setFont(null, null) }
                                            .padding(6.dp)
                                    )
                                }
                                Text(
                                    "IMPORT", color = colors.primary, fontSize = 9.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier
                                        .clickable { fontPicker.launch(arrayOf("font/*", "*/*")) }
                                        .padding(6.dp)
                                )
                            }
                            SectionTitle("Language")
                            AppLanguage.entries.forEach { language ->
                                ChoiceRow(
                                    label = "${language.label} · ${language.nativeLabel}",
                                    selected = viewModel.language == language,
                                    fontFamily = LocalCodeFontFamily.current
                                ) { viewModel.updateLanguage(language) }
                            }
                        }

                        SettingsPage.Code -> {
                            SectionTitle("Syntax colours")
                            Text(
                                "Code panes follow the theme's syntax palette; the " +
                                    "accent colour above recolours highlights and actions.",
                                color = colors.textSecondary, fontSize = 12.sp
                            )
                            Spacer(Modifier.height(10.dp))
                            listOf(
                                "Address" to colors.address,
                                "Mnemonic" to colors.mnemonic,
                                "Operands" to colors.operands,
                                "Registers" to colors.register,
                                "Changed register" to colors.changedReg,
                                "Annotation" to colors.annotation,
                                "Fault" to colors.fault
                            ).forEach { (label, tint) ->
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.padding(vertical = 5.dp)
                                ) {
                                    Box(Modifier.size(12.dp).clip(RoundedCornerShape(3.dp)).background(tint))
                                    Spacer(Modifier.width(10.dp))
                                    Text(label, color = colors.textPrimary, fontSize = 12.sp)
                                }
                            }
                            SectionTitle("Editor behaviour")
                            Text(
                                "Code text is read-only in the analyzer: patch through the " +
                                    "Disasm sheet, the Hex editor or a plugin, so every change " +
                                    "is validated and lands in the undo journal.",
                                color = colors.textSecondary, fontSize = 12.sp, lineHeight = 17.sp
                            )
                        }

                        SettingsPage.Deobf -> {
                            val autoOpen by viewModel.autoDeobfOnOpen.collectAsState()
                            val autoPatch by viewModel.autoDeobfPatch.collectAsState()
                            SectionTitle("Automatic scanning")
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp)
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text("Auto scan on file open", color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        "Runs string decoding, stack strings, anti-debug/OLLVM patterns and decryptor emulation in the background when a binary opens.",
                                        color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
                                    )
                                }
                                Spacer(Modifier.width(10.dp))
                                Switch(checked = autoOpen, onCheckedChange = { viewModel.setAutoDeobfOnOpen(it) })
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp)
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text("Auto NOP safe findings", color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        "After a scan, NOPs patchable anti-debug calls, syscalls, traps and dead branches automatically. Every patch stays in the undo journal.",
                                        color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
                                    )
                                }
                                Spacer(Modifier.width(10.dp))
                                Switch(checked = autoPatch, onCheckedChange = { viewModel.setAutoDeobfPatch(it) })
                            }
                            Text(
                                "Results appear under the binary's ⋮ menu → Deobfuscation. Manual decoder, stack strings and pattern tabs stay available there too.",
                                color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp,
                                modifier = Modifier.padding(top = 6.dp)
                            )
                        }

                        SettingsPage.Mcp -> {
                            Text(
                                "The MCP server is configured in its own dialog: port, " +
                                    "access token and home folder, plus the client JSON.",
                                color = colors.textSecondary, fontSize = 12.sp
                            )
                            Spacer(Modifier.height(10.dp))
                            SettingsRow(Icons.Default.Dns, "Open MCP settings", "Token, port, home folder") { showMcp = true }
                        }

                        SettingsPage.Ai -> {
                            SectionTitle("Client presets")
                            Text(
                                "Copy the JSON that fits your client from MCP Server → Settings → " +
                                    "Other AI clients. The URL-only form is for clients that take a " +
                                    "single endpoint; the full block adds the Authorization header.",
                                color = colors.textSecondary, fontSize = 12.sp, lineHeight = 17.sp
                            )
                            SectionTitle("Protocol")
                            Text(
                                "ELFTrace speaks MCP over Streamable HTTP (and stdio in the " +
                                    "desktop binary). Tools are stateless; a session id is neither " +
                                    "issued nor required.",
                                color = colors.textSecondary, fontSize = 12.sp, lineHeight = 17.sp
                            )
                        }

                        SettingsPage.About -> {
                            val context = LocalContext.current
                            val uriHandler = androidx.compose.ui.platform.LocalUriHandler.current
                            val version = remember {
                                runCatching {
                                    context.packageManager.getPackageInfo(context.packageName, 0)
                                        .let { "${it.versionName} (${it.longVersionCode})" }
                                }.getOrDefault("unknown")
                            }
                            // Hero header: icon, name, version and experimental badge.
                            Surface(
                                shape = RoundedCornerShape(18.dp),
                                color = colors.card,
                                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                                modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp)
                            ) {
                                Column(
                                    Modifier.fillMaxWidth().padding(14.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(72.dp)
                                            .clip(RoundedCornerShape(18.dp))
                                            .background(Color(0xFF160F2B)),
                                        contentAlignment = Alignment.Center
                                    ) {
                                        androidx.compose.foundation.Image(
                                            painter = androidx.compose.ui.res.painterResource(R.drawable.ic_launcher_foreground),
                                            contentDescription = "ELFTrace icon",
                                            modifier = Modifier.size(72.dp)
                                        )
                                    }
                                    Spacer(Modifier.height(10.dp))
                                    Text(
                                        "ELFTrace",
                                        color = colors.textPrimary,
                                        fontSize = 16.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text("Version $version", color = colors.textSecondary, fontSize = 11.5.sp)
                                    Spacer(Modifier.height(8.dp))
                                    Surface(
                                        shape = RoundedCornerShape(20.dp),
                                        color = Color(0xFFFFB300).copy(alpha = 0.16f),
                                        border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFFFFB300).copy(alpha = 0.55f))
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                        ) {
                                            Icon(
                                                Icons.Default.Warning,
                                                contentDescription = null,
                                                tint = Color(0xFFFFB300),
                                                modifier = Modifier.size(14.dp)
                                            )
                                            Spacer(Modifier.width(5.dp))
                                            Text(
                                                "EXPERIMENTAL VERSION",
                                                color = Color(0xFFFFB300),
                                                fontSize = 10.sp,
                                                fontWeight = FontWeight.Bold,
                                                letterSpacing = 0.6.sp
                                            )
                                        }
                                    }
                                    Spacer(Modifier.height(8.dp))
                                    Text(
                                        "Static analysis for Android/iOS native binaries (ELF), APK packages, DEX bytecode and React Native Hermes bundles, with an on-device MCP server for AI agents.",
                                        color = colors.textSecondary,
                                        fontSize = 11.5.sp,
                                        lineHeight = 16.sp,
                                        textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                    )
                                }
                            }

                            // Experimental notice box
                            InfoBox("Experimental Build", "Clone / custom version") {
                                Row(verticalAlignment = Alignment.Top) {
                                    Icon(
                                        Icons.Default.Science,
                                        contentDescription = null,
                                        tint = Color(0xFFFFB300),
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        "This is an experimental clone version of ELFTrace, not the official release. Features, MCP tools and behavior may change, break or differ from the upstream project. Use at your own risk.",
                                        color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.5.sp
                                    )
                                }
                            }

                            // Credits with icons
                            InfoBox("Credits & Ownership", null) {
                                CreditIconLine(Icons.Default.Person, "Project creator", "HansQ", colors.primary)
                                CreditIconLine(Icons.Default.Star, "Present project manager", "FlyPhantomFly", colors.address)
                                CreditIconLine(Icons.Default.Build, "Clone version maker / App owner", "S͜͡DUDE", colors.annotation)
                            }

                            // Clickable GitHub box
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = colors.surface,
                                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 5.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .clickable {
                                        runCatching {
                                            uriHandler.openUri("https://github.com/FlyPhantomFly/elftrace")
                                        }
                                    }
                            ) {
                                Column(Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 11.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            Icons.Default.Code,
                                            contentDescription = null,
                                            tint = colors.primary,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(Modifier.width(8.dp))
                                        Column(Modifier.weight(1f)) {
                                            Text(
                                                "Original Project · GitHub",
                                                color = colors.primary,
                                                fontSize = 13.sp,
                                                fontWeight = FontWeight.Bold
                                            )
                                            Text(
                                                "https://github.com/FlyPhantomFly/elftrace",
                                                color = colors.textPrimary,
                                                fontSize = 11.5.sp,
                                                fontWeight = FontWeight.Medium,
                                                maxLines = 2,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                        Icon(
                                            Icons.Default.OpenInBrowser,
                                            contentDescription = "Open GitHub",
                                            tint = colors.primary,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    }
                                    Spacer(Modifier.height(5.dp))
                                    Text(
                                        "Tap to open the upstream ELFTrace repository in your browser. Based on the ELFTrace project by HansQ and maintained by FlyPhantomFly.",
                                        color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
                                    )
                                }
                            }

                            InfoBox("Built with", null) {
                                Row(verticalAlignment = Alignment.Top) {
                                    Icon(
                                        Icons.Default.Code,
                                        contentDescription = null,
                                        tint = colors.textSecondary,
                                        modifier = Modifier.size(15.dp)
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        "Kotlin · Jetpack Compose · Rust (Unicorn emulator, Capstone disassembler, Ghidra decompiler backend) · 88 MCP tools",
                                        color = colors.textSecondary, fontSize = 11.5.sp, lineHeight = 16.sp
                                    )
                                }
                            }
                        }

                        SettingsPage.Help -> {
                            InfoBox("1 · Files & Inputs", "Open and navigate binaries") {
                                HelpLine("Supported inputs", "ELF (.so/.dylib), APK/APKS/XAPK/APKM (pick a native library inside), Hermes (.hbc / index.android.bundle), Il2CppDumper script.json.")
                                HelpLine("Files screen", "All / Functions / JNI / IDA View chips filter the current binary. Search box, recent files, installed-app picker with icons, and a Package screen for APKs.")
                                HelpLine("IDA View", "Whole-image listing in address order: function banners, inline xrefs, minimap, jump-to-address, BACK/FWD history, function index, text size A-/A+ and long-press patch menu.")
                                HelpLine("Installed apps", "Pick an app to list its native libraries and split APKs; app icons are shown in the list.")
                            }
                            InfoBox("2 · Code Views & Analysis", "Disasm, Decompile, Flowchart, Hex") {
                                HelpLine("Disasm", "Instruction listing with xrefs, callers/callees, trace value, Frida hook script, rename, assemble, propagate and quick patches. Patch sheet also has Go to IDA View.")
                                HelpLine("Decompile", "Ghidra helper (with in-house fallback) to pseudo-C; search, copy, code export to C/JSON.")
                                HelpLine("Flowchart", "Control-flow graph: pan/zoom, reset, copy, direction switch (Top→Bottom / Bottom→Up / Left→Right / Right→Left), search highlights, block filter, and grid-tile patch/action sheet (NOP/False/True/Void, Assemble, Rename, Propagate, Frida, Undo, Export).")
                                HelpLine("Hex", "Hex/ASCII rows with whole-file byte/text search (wildcards), go-to-address, in-place edit and copy dump.")
                                HelpLine("Analysis", "Strings with xrefs, CPU emulator (args, buffers, Java strings/objects, JNI), Security radar, Call graph, Native links, Compare Builds, Recover Functions, Library Functions, Il2Cpp JSON.")
                            }
                            InfoBox("3 · Patching & Saving", "Every change is undoable") {
                                HelpLine("Quick patches", "NOP, False, True, Void on any instruction; Assemble/hex patch with preview; Rename function; Propagate identical clones; Frida hook generator.")
                                HelpLine("Patch history", "Overflow menu → Patch history shows durable journal with before/after bytes; export as Markdown.")
                                HelpLine("Undo / Export", "Undo from Disasm/IDA/Flowchart sheets; Export writes the patched binary to Downloads. Rebuild App replaces the library/bundle inside an APK, signs and installs.")
                                HelpLine("Signatures & reports", "Apply/Export signature JSON, Export report (Markdown) and Export report (HTML) with radar, plugin findings and patch journal.")
                            }
                            InfoBox("4 · Deobfuscation Toolkit", "Overflow → Deobfuscation") {
                                HelpLine("Auto Scan", "One tap: decodes suspicious strings (Base64/Hex/single-byte XOR/code XOR keys), reconstructs stack strings, scans anti-debug/OLLVM patterns and emulates detected decryptor functions under Unicorn.")
                                HelpLine("Strings decoder", "Manual decoder: XOR 1-byte brute force, 2-byte brute force, repeating key, RC4, Base64 and Hex with copy.")
                                HelpLine("Stack strings & Patterns", "Reconstructs stack-built strings from mov/movk+str sequences; lists anti-debug calls/syscalls/traps/marker strings and OLLVM indirect branches/opaque predicates with one-tap NOP or NOP ALL.")
                                HelpLine("Automation", "Settings → Deobfuscation: Auto scan on file open (default OFF) and Auto NOP safe findings (default OFF). Overflow menu shows result count badge.")
                            }
                            InfoBox("5 · Plugins & Security", "Rules, scripts and radar") {
                                HelpLine("Plugins", "Built-in security rules plus custom rules and Rhai scripts. Scan All runs every enabled plugin; expanding the first plugin auto-scans all. Import/Share JSON bundles, Radar button, Patch All with confirmation.")
                                HelpLine("Security radar", "Anti-analysis score 0-100 with grouped findings; appears in Plugins, overflow menu and reports.")
                            }
                            InfoBox("6 · APK, DEX & Package", "Inspect and rebuild packages") {
                                HelpLine("Package screen", "Signature verdict and key history, packers/frameworks, components and who can reach them, resources, DEX classes/strings/disasm/xrefs, native links.")
                                HelpLine("Rebuild App", "Replace a patched library or Hermes bundle in the APK, sign on-device and install.")
                                HelpLine("Split bundles", "APKS/XAPK/APKM are unpacked and every split is signed with the same key.")
                            }
                            InfoBox("7 · MCP Server (88 tools)", "AI agent access") {
                                HelpLine("Start", "Overflow menu → MCP Server → switch ON. Local URL http://127.0.0.1:8765/mcp; Allow other devices (LAN) needs token; copy Client config JSON or URL-only form.")
                                HelpLine("Settings", "Port, Require token (default ON), NEW TOKEN, Authorization header copy, Home folder + GRANT all-files, Battery exemption, Activity log.")
                                HelpLine("Tool groups", "ELF/disasm/decompile/xrefs/emulate/strings/security; APK/DEX/package/rebuild/icon/manifest/signature/packers; Hermes HBC tools + hbc_diff; plugins validate/add/run; workspace bookmarks/notes/export/import; deobf_scan/decode_string/deobf_patch/emulate decryptor/stack strings; patch preview/ideas/callers/history.")
                            }
                            InfoBox("8 · Settings & Appearance", "Make it yours") {
                                HelpLine("Appearance", "Theme (Dark/Light/AMOLED/Auto), accent colour/custom picker, text size slider, code font import, language.")
                                HelpLine("Deobfuscation", "Auto scan on open and Auto NOP safe findings switches.")
                                HelpLine("Shortcuts", "Ctrl+F search, Ctrl+G go to address, Ctrl+C copy, Ctrl+Shift+A assemble (Meta+/ lists them); multi-select rows for copy/bookmark/NOP.")
                            }
                        }
                    }
                    Spacer(Modifier.height(20.dp))
                }
            }
        }
    }

    if (showMcp) {
        McpServerDialog(onDismiss = { showMcp = false })
    }

    // Accent picker: the preset list first, then custom entries, like a native
    // settings dialog. The chosen value applies live and the dialog closes.
    if (showAccentDialog) {
        AlertDialog(
            onDismissRequest = { showAccentDialog = false },
            title = { Text("Accent colour", fontWeight = FontWeight.SemiBold) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    AccentPreset.entries.forEach { preset ->
                        val selected = viewModel.customAppearance.accentColor == null &&
                            appearance.accent == preset
                        AccentChoiceRow(
                            label = "${preset.label}${if (preset == AccentPreset.Teal) " (default)" else ""}",
                            selected = selected,
                            swatch = preset.color
                        ) {
                            viewModel.customAppearance.setAccent(null)
                            appearance.updateAccent(preset)
                            showAccentDialog = false
                        }
                    }
                    AccentChoiceRow(
                        label = "Custom colour…",
                        selected = false,
                        swatch = null
                    ) {
                        showAccentDialog = false
                        showCustomColour = true
                    }
                    AccentChoiceRow(
                        label = "Pick from image…",
                        selected = false,
                        swatch = null
                    ) {
                        showAccentDialog = false
                        imagePicker.launch(arrayOf("image/*"))
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAccentDialog = false }) { Text("CANCEL") }
            }
        )
    }

    if (showCustomColour) {
        // Hue, saturation and brightness sliders with a live swatch and a
        // read-only hex readout, the shape a native colour dialog uses.
        val preview = Color.hsv(customHue, customSat, customBright)
        val hexPreview = "#%06X".format(0xFFFFFF and preview.toArgb())
        AlertDialog(
            onDismissRequest = { showCustomColour = false },
            title = { Text("Custom accent colour", fontWeight = FontWeight.SemiBold) },
            text = {
                Column {
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .height(64.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(preview)
                    )
                    Spacer(Modifier.height(12.dp))
                    ColourSlider(
                        label = "Hue · ${customHue.toInt()}°",
                        value = customHue,
                        range = 0f..360f,
                        onValueChange = { customHue = it },
                        swatch = Color.hsv(customHue, 1f, 1f)
                    )
                    ColourSlider(
                        label = "Saturation · ${(customSat * 100).toInt()}%",
                        value = customSat,
                        range = 0f..1f,
                        onValueChange = { customSat = it },
                        swatch = Color.hsv(customHue, customSat, 1f)
                    )
                    ColourSlider(
                        label = "Brightness · ${(customBright * 100).toInt()}%",
                        value = customBright,
                        range = 0f..1f,
                        onValueChange = { customBright = it },
                        swatch = Color.hsv(customHue, 1f, customBright)
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = hexPreview,
                        onValueChange = { input ->
                            val parsed = runCatching {
                                android.graphics.Color.parseColor(
                                    if (input.startsWith("#")) input else "#$input"
                                )
                            }.getOrNull()
                            if (parsed != null) {
                                val hsv = FloatArray(3)
                                android.graphics.Color.colorToHSV(parsed, hsv)
                                customHue = hsv[0]
                                customSat = hsv[1]
                                customBright = hsv[2]
                            }
                        },
                        label = { Text("Hex colour") },
                        singleLine = true,
                        textStyle = androidx.compose.material3.LocalTextStyle.current.copy(
                            fontFamily = LocalCodeFontFamily.current
                        ),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.customAppearance.setAccent(preview)
                    showCustomColour = false
                }) { Text("SAVE") }
            },
            dismissButton = {
                TextButton(onClick = { showCustomColour = false }) { Text("CANCEL") }
            }
        )
    }
}

@Composable
private fun SectionCard(title: String, content: @Composable ColumnScope.() -> Unit) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(bottom = 10.dp)) {
        Text(
            title.uppercase(),
            color = colors.textSecondary, fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp,
            modifier = Modifier.padding(start = 4.dp, bottom = 6.dp)
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(colors.surface)
                .border(1.dp, colors.border, RoundedCornerShape(14.dp))
                .padding(vertical = 4.dp),
            content = content
        )
    }
}

@Composable
private fun SettingsRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Icon(icon, contentDescription = null, tint = colors.primary, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, color = colors.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Text(subtitle, color = colors.textSecondary, fontSize = 10.5.sp)
        }
        Icon(
            Icons.Default.ChevronRight, contentDescription = null,
            tint = colors.textSecondary, modifier = Modifier.size(18.dp)
        )
    }
}

@Composable
private fun SectionTitle(text: String) {
    val colors = LocalELFTraceColors.current
    Text(
        text.uppercase(),
        color = colors.textSecondary, fontSize = 10.sp,
        fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp,
        modifier = Modifier.padding(start = 4.dp, top = 12.dp, bottom = 6.dp)
    )
}

@Composable
private fun SegmentedChoices(options: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(colors.surface)
            .border(1.dp, colors.border, RoundedCornerShape(10.dp))
            .padding(3.dp)
    ) {
        options.forEachIndexed { index, label ->
            val isSelected = index == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(8.dp))
                    .background(if (isSelected) colors.primary else Color.Transparent)
                    .clickable(role = Role.RadioButton) { onSelect(index) }
                    .padding(vertical = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    label,
                    color = if (isSelected) colors.bg else colors.textSecondary,
                    fontSize = 11.5.sp, fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium
                )
            }
        }
    }
}

@Composable
private fun ChoiceRow(
    label: String,
    selected: Boolean,
    fontFamily: FontFamily,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 10.dp)
    ) {
        Text(
            label, color = colors.textPrimary, fontSize = 13.sp,
            fontFamily = fontFamily, modifier = Modifier.weight(1f)
        )
        RadioButton(
            selected = selected,
            onClick = onClick,
            colors = RadioButtonDefaults.colors(selectedColor = colors.primary)
        )
    }
}


/** One row of the accent picker: optional swatch, label, and a check mark. */
@Composable
private fun AccentChoiceRow(
    label: String,
    selected: Boolean,
    swatch: Color?,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp, horizontal = 4.dp)
    ) {
        if (swatch != null) {
            Box(Modifier.size(18.dp).clip(RoundedCornerShape(50)).background(swatch))
            Spacer(Modifier.width(10.dp))
        }
        Text(
            label,
            color = colors.textPrimary,
            fontSize = 14.sp,
            modifier = Modifier.weight(1f)
        )
        if (selected) {
            Icon(Icons.Default.Check, contentDescription = "Selected", tint = colors.primary, modifier = Modifier.size(18.dp))
        }
    }
}


/** One HSV slider: its label, a trail in the channel colour and the thumb. */
@Composable
private fun ColourSlider(
    label: String,
    value: Float,
    range: ClosedFloatingPointRange<Float>,
    onValueChange: (Float) -> Unit,
    swatch: Color
) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.padding(vertical = 2.dp)) {
        Text(label, color = colors.textPrimary, fontSize = 12.sp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Slider(
                value = value,
                onValueChange = onValueChange,
                valueRange = range,
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(8.dp))
            Box(
                Modifier
                    .size(16.dp)
                    .clip(RoundedCornerShape(50))
                    .background(swatch)
            )
        }
    }
}

/** A bordered box card used by the Help and About pages. */
@Composable
private fun InfoBox(
    title: String,
    subtitle: String?,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = colors.surface,
        border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
        modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp)
    ) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 11.dp)) {
            Text(title, color = colors.primary, fontSize = 13.5.sp, fontWeight = FontWeight.Bold)
            if (!subtitle.isNullOrBlank()) {
                Text(subtitle, color = colors.textSecondary, fontSize = 10.5.sp)
            }
            Spacer(Modifier.height(7.dp))
            content()
        }
    }
}

@Composable
private fun CreditLine(label: String, value: String) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, color = colors.textSecondary, fontSize = 11.5.sp, modifier = Modifier.weight(1f))
        Spacer(Modifier.width(8.dp))
        Text(value, color = colors.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun CreditIconLine(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    value: String,
    tint: Color
) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(28.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(tint.copy(alpha = 0.14f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(15.dp))
        }
        Spacer(Modifier.width(9.dp))
        Text(label, color = colors.textSecondary, fontSize = 11.5.sp, modifier = Modifier.weight(1f))
        Spacer(Modifier.width(8.dp))
        Text(value, color = colors.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun HelpLine(title: String, body: String) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(title, color = colors.textPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(1.dp))
        Text(body, color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.5.sp)
    }
}
