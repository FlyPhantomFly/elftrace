package io.elftrace.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import io.elftrace.app.core.AppLogo
import io.elftrace.app.core.Messages
import io.elftrace.app.ui.components.AppearanceActions
import io.elftrace.app.ui.components.AppearanceDialog
import io.elftrace.app.ui.components.AppearanceUi
import io.elftrace.app.viewmodel.ELFTraceViewModel

/**
 * The Appearance dialog over the view model's settings. Call it whether or not
 * it is [visible]: the file pickers must stay registered to receive their answer
 * after the activity is recreated behind them.
 */
@Composable
internal fun AppearanceHost(viewModel: ELFTraceViewModel, visible: Boolean, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val report: (String) -> Unit = { Messages.show(it) }
    val image = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { viewModel.pickAccentFromImage(context.applicationContext, it, report) }
    }
    val font = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { viewModel.importCodeFont(context.applicationContext, it, report) }
    }
    if (!visible) return
    val appearance = viewModel.appearance
    var logo by remember { mutableStateOf(AppLogo.chosen(context)) }
    val custom = viewModel.customAppearance
    AppearanceDialog(
        ui = AppearanceUi(
            mode = appearance.mode,
            accent = appearance.accent,
            customAccent = custom.accentColor,
            wallpaper = custom.wallpaperFor(appearance.mode),
            textScale = appearance.textScale,
            codeFont = appearance.codeFont,
            compactRows = appearance.compactRows,
            fontName = custom.fontPath?.let { custom.fontName ?: "font" },
            language = viewModel.language,
            logo = logo
        ),
        actions = AppearanceActions(
            onMode = viewModel::updateThemeMode,
            onAccent = {
                custom.setAccent(null)
                appearance.updateAccent(it)
            },
            onCustomAccent = { custom.setAccent(it) },
            onAccentFromImage = { image.launch(arrayOf("image/*")) },
            onWallpaper = { custom.setWallpaper(it) },
            onTextScale = appearance::updateTextScale,
            onCodeFont = {
                viewModel.removeCodeFont()
                appearance.updateCodeFont(it)
            },
            onCompactRows = appearance::updateCompactRows,
            onImportFont = { font.launch(arrayOf("font/*", "application/octet-stream", "*/*")) },
            onRemoveFont = viewModel::removeCodeFont,
            onLanguage = viewModel::updateLanguage,
            onLogo = {
                logo = it
                AppLogo.choose(context.applicationContext, it)
            }
        ),
        onDismiss = onDismiss
    )
}
