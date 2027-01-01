package io.elftrace.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.db.KIND_HERMES
import io.elftrace.app.core.db.KIND_PACKAGE
import io.elftrace.app.core.db.SessionRecord
import io.elftrace.app.ui.components.PhantomScene
import io.elftrace.app.ui.components.animationsOn
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.FlatRow
import io.elftrace.app.ui.theme.LocalCodeFontFamily
import io.elftrace.app.ui.theme.LocalCompactRows
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.heading
import io.elftrace.app.ui.theme.rowHeight
import io.elftrace.app.ui.theme.tr
import io.elftrace.app.viewmodel.RecentFile

data class StartActions(
    val apps: () -> Unit = {},
    val file: () -> Unit = {},
    val server: () -> Unit = {},
    val settings: () -> Unit = {},
    val help: () -> Unit = {},
    val resume: () -> Unit = {},
    val open: (SessionRecord) -> Unit = {},
    val manage: () -> Unit = {},
    /** The opening drawing is over, so it is not played again. */
    val greeted: () -> Unit = {}
)

/** What can be gone on with: a file and the function that was open in it. */
data class Resumable(val file: String, val function: String)

/** Tall enough for the phantom, short enough that the ways in stay on the first screen. */
private val SCENE_HEIGHT = 264.dp

/** The Files screen while nothing is open: what the app takes, and what was read last. */
@Composable
internal fun StartPane(
    version: String,
    recent: List<RecentFile>,
    resume: Resumable?,
    greet: Boolean,
    actions: StartActions,
    modifier: Modifier = Modifier,
    /** A short window keeps the room for the rows. */
    scene: Boolean = true,
    now: Long = System.currentTimeMillis()
) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(Modifier.fillMaxWidth()) {
            if (scene) PhantomScene(greet && animationsOn(), Modifier.fillMaxWidth().height(SCENE_HEIGHT), actions.greeted)
            Row(Modifier.align(Alignment.TopEnd)) {
                // Over the picture's night sky in every theme.
                val tint = if (scene) Color(0xFFEAF6FD) else colors.textSecondary
                IconButton(onClick = actions.help) {
                    Icon(Icons.AutoMirrored.Filled.HelpOutline, tr("Help"), Modifier.size(20.dp), tint)
                }
                IconButton(onClick = actions.settings) {
                    Icon(Icons.Default.Settings, tr("Settings"), Modifier.size(20.dp), tint)
                }
            }
            if (!scene) Title(Modifier.align(Alignment.CenterStart).padding(start = 21.dp))
        }
        if (scene) Title(Modifier.padding(top = 4.dp))
        Prompt(version, Modifier.padding(top = 6.dp, bottom = 16.dp))
        Column(Modifier.padding(horizontal = 12.dp).widthIn(max = 560.dp).fillMaxWidth()) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                resume?.let {
                    val place = if (it.function.isEmpty()) it.file else "${it.file}, ${it.function}"
                    Starter(Icons.Default.History, "Go on where you were", place, alive = true, actions.resume)
                }
                Starter(
                    Icons.Default.Android, "An installed app",
                    "Its libraries, classes and manifest, straight from this phone", onClick = actions.apps
                )
                Starter(
                    Icons.Default.FileOpen, "A file",
                    "An APK, a library (.so), or a React Native bundle (.hbc)", onClick = actions.file
                )
                Starter(
                    Icons.Default.Hub, "MCP Server",
                    "Lets an AI client on this phone or your computer use the tools", onClick = actions.server
                )
            }
            if (recent.isNotEmpty()) {
                Row(Modifier.padding(start = 9.dp, top = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Eyebrow("RECENT", Modifier.weight(1f))
                    DialogTextButton("Manage", onClick = actions.manage)
                }
                recent.forEach { file -> RecentRow(file, now) { actions.open(file.session) } }
            }
            Spacer(Modifier.height(12.dp))
        }
    }
}

@Composable
private fun Title(modifier: Modifier) {
    val colors = LocalELFTraceColors.current
    Text(
        buildAnnotatedString {
            withStyle(SpanStyle(color = colors.primary)) { append("ELF") }
            withStyle(SpanStyle(color = colors.textPrimary)) { append("TRACE") }
        },
        fontSize = 19.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 7.sp,
        maxLines = 1,
        modifier = modifier.heading()
    )
}

/** The version in a prompt line with a block cursor. */
@Composable
private fun Prompt(version: String, modifier: Modifier) {
    val colors = LocalELFTraceColors.current
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Text(
            buildAnnotatedString {
                withStyle(SpanStyle(color = colors.alive)) { append("$ ") }
                append("elftrace $version")
            },
            color = colors.textSecondary,
            fontFamily = LocalCodeFontFamily.current,
            fontSize = 12.sp
        )
        Spacer(Modifier.width(5.dp))
        Box(Modifier.size(width = 7.dp, height = 14.dp).background(colors.alive))
    }
}

@Composable
private fun Starter(
    icon: ImageVector,
    title: String,
    about: String,
    alive: Boolean = false,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(colors.surface)
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = rowHeight(tall = 60.dp, compact = 48.dp))
            .padding(horizontal = 14.dp, vertical = if (LocalCompactRows.current) 6.dp else 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            icon,
            contentDescription = null,
            tint = if (alive) colors.alive else colors.primary,
            modifier = Modifier.size(22.dp)
        )
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(tr(title), color = colors.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            Text(
                about,
                color = colors.textSecondary,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun RecentRow(file: RecentFile, now: Long, onOpen: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val session = file.session
    FlatRow(onClick = onOpen, onClickLabel = tr("Open")) {
        Column(Modifier.weight(1f)) {
            Text(
                session.title,
                color = if (file.hasCopy) colors.textPrimary else colors.textSecondary,
                fontFamily = LocalCodeFontFamily.current,
                fontSize = 13.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                listOfNotNull(
                    when (session.kind) {
                        KIND_HERMES -> "Hermes bundle"
                        KIND_PACKAGE -> "App"
                        else -> "Library"
                    },
                    openedAt(session.lastOpened, now),
                    notesLine(file)
                ).joinToString("  ·  "),
                color = colors.textSecondary,
                fontSize = 12.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
