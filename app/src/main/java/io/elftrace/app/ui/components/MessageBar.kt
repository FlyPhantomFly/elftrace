package io.elftrace.app.ui.components

import android.app.Dialog
import android.content.Context
import android.content.Intent
import android.view.Gravity
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import android.webkit.MimeTypeMap
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.rememberCompositionContext
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toDrawable
import androidx.lifecycle.findViewTreeLifecycleOwner
import androidx.lifecycle.setViewTreeLifecycleOwner
import androidx.savedstate.findViewTreeSavedStateRegistryOwner
import androidx.savedstate.setViewTreeSavedStateRegistryOwner
import io.elftrace.app.core.Clipboard
import io.elftrace.app.core.Message
import io.elftrace.app.core.Messages
import io.elftrace.app.core.SavedFile
import io.elftrace.app.ui.theme.DialogTextButton
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.dialogMaxHeight
import io.elftrace.app.ui.theme.touchIconSize
import io.elftrace.app.ui.theme.tr
import kotlinx.coroutines.delay

/**
 * Shows [Messages] at the bottom of the screen. A message has a window of its
 * own: a sheet is a window too, and would cover a bar drawn by the screen below
 * it. The window takes no focus, so the keyboard and Back stay where they are.
 */
@Composable
fun MessageBarHost() {
    val message by Messages.current.collectAsState()
    message?.let { shown ->
        key(shown.id) {
            val context = LocalContext.current
            if (!shown.error) {
                LaunchedEffect(Unit) {
                    delay(readingTime(context, shown))
                    Messages.dismiss(shown.id)
                }
            }
            OverlayWindow { MessageBar(shown) { Messages.dismiss(shown.id) } }
        }
    }
}

/** How long a message stays; longer where the user asked Android for more time. */
private fun readingTime(context: Context, message: Message): Long {
    val actions = message.file != null || message.action != null
    val plain = (2_500 + message.text.length * 45).coerceAtMost(7_000) + if (actions) 3_000 else 0
    if (android.os.Build.VERSION.SDK_INT < 29) return plain.toLong()
    val flags = AccessibilityManager.FLAG_CONTENT_TEXT or
        if (actions) AccessibilityManager.FLAG_CONTENT_CONTROLS else 0
    return context.getSystemService(AccessibilityManager::class.java)
        ?.getRecommendedTimeoutMillis(plain, flags)?.toLong() ?: plain.toLong()
}

@Composable
private fun OverlayWindow(content: @Composable () -> Unit) {
    val view = LocalView.current
    val density = LocalDensity.current
    val parent = rememberCompositionContext()
    val current by rememberUpdatedState(content)
    DisposableEffect(view) {
        val dialog = Dialog(view.context)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.setCanceledOnTouchOutside(false)
        val compose = ComposeView(view.context).apply {
            setParentCompositionContext(parent)
            setContent { CompositionLocalProvider(LocalDensity provides density) { current() } }
        }
        dialog.setContentView(compose)
        dialog.window?.apply {
            decorView.setViewTreeLifecycleOwner(view.findViewTreeLifecycleOwner())
            decorView.setViewTreeSavedStateRegistryOwner(view.findViewTreeSavedStateRegistryOwner())
            setBackgroundDrawable(android.graphics.Color.TRANSPARENT.toDrawable())
            clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
            addFlags(
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL
            )
            setGravity(Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL)
            setLayout(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            attributes = attributes.apply { y = (BAR_LIFT_DP * density.density).toInt() }
        }
        // The activity may be finishing while the message arrives.
        runCatching { dialog.show() }
        onDispose { runCatching { dialog.dismiss() } }
    }
}

/** Clear of the navigation bar, which stays usable under a message. */
private const val BAR_LIFT_DP = 72

@Composable
internal fun MessageBar(message: Message, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.elevated,
        border = BorderStroke(1.dp, if (message.error) colors.fault else colors.elevatedBorder),
        modifier = Modifier.padding(horizontal = 12.dp).widthIn(max = 560.dp).fillMaxWidth()
    ) {
        Column(Modifier.padding(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    message.text,
                    color = if (message.error) colors.fault else colors.textPrimary,
                    fontSize = 13.sp,
                    lineHeight = 18.sp,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(max = dialogMaxHeight(0.4f, 320.dp))
                        .verticalScroll(rememberScrollState())
                        .padding(vertical = 6.dp)
                        .semantics {
                            liveRegion = if (message.error) LiveRegionMode.Assertive else LiveRegionMode.Polite
                        }
                )
                IconButton(onClick = onDismiss, modifier = Modifier.touchIconSize()) {
                    Icon(
                        Icons.Default.Close,
                        contentDescription = tr("Dismiss"),
                        tint = colors.textSecondary,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
            if (message.error || message.file != null || message.action != null) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    message.action?.let { action ->
                        DialogTextButton(action.label, onClick = {
                            onDismiss()
                            action.run()
                        })
                    }
                    message.file?.let { file ->
                        DialogTextButton("Open", onClick = { hand(context, file, Intent.ACTION_VIEW) })
                        DialogTextButton("Share", onClick = { hand(context, file, Intent.ACTION_SEND) })
                    }
                    if (message.error) {
                        DialogTextButton("Copy", onClick = { Clipboard.copy(context, message.text, "ELFTrace message") })
                    }
                }
            }
        }
    }
}

/** Gives [file] to an app the user picks. */
private fun hand(context: Context, file: SavedFile, action: String) {
    val extension = file.name.substringAfterLast('.', "").lowercase()
    val type = when (extension) {
        "md", "c", "txt", "js" -> "text/plain"
        else -> MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension) ?: "application/octet-stream"
    }
    val intent = Intent(action).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    if (action == Intent.ACTION_SEND) {
        intent.setType(type).putExtra(Intent.EXTRA_STREAM, file.uri)
        intent.clipData = android.content.ClipData.newUri(context.contentResolver, file.name, file.uri)
    } else {
        intent.setDataAndType(file.uri, type)
    }
    runCatching { context.startActivity(Intent.createChooser(intent, file.name)) }
        .onFailure { Messages.show("No app can take ${file.name}") }
}
