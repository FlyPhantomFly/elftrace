package io.elftrace.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.AppLogo
import io.elftrace.app.ui.theme.*

/** What the appearance controls change; the view model stores it. */
data class AppearanceActions(
    val onMode: (ThemeMode) -> Unit = {},
    val onAccent: (AccentPreset) -> Unit = {},
    val onCustomAccent: (Color) -> Unit = {},
    val onAccentFromImage: () -> Unit = {},
    val onWallpaper: (Color?) -> Unit = {},
    val onTextScale: (Float) -> Unit = {},
    val onCodeFont: (CodeFont) -> Unit = {},
    val onCompactRows: (Boolean) -> Unit = {},
    val onImportFont: () -> Unit = {},
    val onRemoveFont: () -> Unit = {},
    val onLanguage: (AppLanguage) -> Unit = {},
    val onLogo: (AppLogo) -> Unit = {}
)

/** The values the controls show. */
data class AppearanceUi(
    val mode: ThemeMode = ThemeMode.Dark,
    val accent: AccentPreset = AccentPreset.Green,
    val customAccent: Color? = null,
    val wallpaper: Color? = null,
    val textScale: Float = 1f,
    val codeFont: CodeFont = CodeFont.Mono,
    val compactRows: Boolean = false,
    val fontName: String? = null,
    val language: AppLanguage = AppLanguage.English,
    val logo: AppLogo = AppLogo.EPhantom
)

/** Page background tints offered beside "Custom color". */
private val Wallpapers = listOf(
    "Blue" to CustomAppearance.StartingWallpaper,
    "Purple" to Color(0xFF7C3AED),
    "Green" to Color(0xFF16A34A),
    "Red" to Color(0xFFDC2626),
    "Amber" to Color(0xFFD97706)
)

@Composable
internal fun AppearanceDialog(ui: AppearanceUi, actions: AppearanceActions, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Dialog(onDismissRequest = onDismiss) {
        Card(
            colors = CardDefaults.cardColors(containerColor = colors.surface),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth().heightIn(max = dialogMaxHeight(fraction = 0.85f, max = 640.dp))
        ) {
            AppearanceSheet(ui, actions, onDismiss)
        }
    }
}

/** The dialog body without its window, so it can be rendered on the JVM. */
@Composable
internal fun AppearanceSheet(ui: AppearanceUi, actions: AppearanceActions, onClose: () -> Unit) {
    val colors = LocalELFTraceColors.current
    var picking by remember { mutableStateOf<Picking?>(null) }
    Column(Modifier.fillMaxWidth().padding(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 10.dp)) {
        Text(tr("Appearance"), color = colors.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold, modifier = Modifier.heading())
        Column(Modifier.weight(1f, fill = false).fillMaxWidth().verticalScroll(rememberScrollState())) {
            Section(tr("Theme"))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    ThemeMode.Dark to "Dark",
                    ThemeMode.Light to "Light",
                    ThemeMode.Amoled to "AMOLED",
                    ThemeMode.Phantom to "Phantom",
                    ThemeMode.Auto to "Auto"
                ).forEach { (mode, name) ->
                    SelectableChip(name, ui.mode == mode, onClick = { actions.onMode(mode) })
                }
            }

            Section(tr("Logo"))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
                maxItemsInEachRow = 3
            ) {
                AppLogo.entries.forEach { logo ->
                    LogoChoice(logo, ui.logo == logo, Modifier.weight(1f)) { actions.onLogo(logo) }
                }
            }
            Text(
                "Changes the icon on the home screen. Some home screens then drop a shortcut you placed; " +
                    "put it back from the list of apps.",
                color = colors.textSecondary, fontSize = 11.sp, lineHeight = 15.sp
            )

            Section(tr("Accent color"))
            Swatches {
                AccentPreset.entries.forEach { preset ->
                    Swatch(preset.label, preset.color, ui.customAccent == null && ui.accent == preset) {
                        actions.onAccent(preset)
                    }
                }
                ui.customAccent?.let { Swatch("Custom", it, selected = true) { picking = Picking.Accent } }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { picking = Picking.Accent }) { Text(tr("Custom color"), fontSize = 12.sp) }
                TextButton(onClick = actions.onAccentFromImage) { Text(tr("Pick from image"), fontSize = 12.sp) }
            }

            Section(tr("Wallpaper color"))
            Text("Tints the page background.", color = colors.textSecondary, fontSize = 11.sp)
            Swatches {
                Swatch("No tint", colors.card, ui.wallpaper == null) { actions.onWallpaper(null) }
                Wallpapers.forEach { (name, color) ->
                    Swatch("$name wallpaper", color, ui.wallpaper == color) { actions.onWallpaper(color) }
                }
                ui.wallpaper?.takeIf { chosen -> Wallpapers.none { it.second == chosen } }?.let {
                    Swatch("Custom wallpaper", it, selected = true) { picking = Picking.Wallpaper }
                }
            }
            TextButton(onClick = { picking = Picking.Wallpaper }) { Text(tr("Custom color"), fontSize = 12.sp) }

            Section(tr("Text size"))
            // Saved when the finger lifts: applying each step would rescale the
            // slider under it.
            var scale by remember(ui.textScale) { mutableStateOf(ui.textScale) }
            Slider(
                value = scale,
                onValueChange = { scale = it },
                onValueChangeFinished = { actions.onTextScale(scale) },
                valueRange = AppearanceState.MIN_TEXT_SCALE..AppearanceState.MAX_TEXT_SCALE,
                steps = 6,
                colors = sliderColors(),
                modifier = Modifier.fillMaxWidth().semantics { contentDescription = "Text size" }
            )
            Text(
                "${(scale * 100 + 0.5f).toInt()}% of the system font size",
                color = colors.textSecondary, fontSize = 11.sp
            )

            Section(tr("Code font"))
            CodeFont.entries.forEach { font ->
                Choice(font.label, ui.fontName == null && ui.codeFont == font, font.family) { actions.onCodeFont(font) }
            }
            ui.fontName?.let { name ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "${tr("Custom font")}: $name",
                        color = colors.textPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = actions.onRemoveFont) { Text(tr("Remove"), fontSize = 12.sp) }
                }
            }
            TextButton(onClick = actions.onImportFont) { Text(tr("Import a font file…"), fontSize = 12.sp) }
            Text(
                "Used for code and listings. The Hex view stays monospace, so its columns line up.",
                color = colors.textSecondary, fontSize = 11.sp
            )

            Section(tr("Row density"))
            Choice("Comfortable", !ui.compactRows) { actions.onCompactRows(false) }
            Choice("Compact rows", ui.compactRows) { actions.onCompactRows(true) }
            Text(
                tr("Compact rows fit more on screen, with the shorter list rows of earlier releases."),
                color = colors.textSecondary, fontSize = 11.sp
            )

            Section(tr("Language"))
            AppLanguage.entries.forEach { language ->
                val name = listOf(language.label, language.nativeLabel).distinct().joinToString(" · ")
                Choice(name, ui.language == language) {
                    actions.onLanguage(language)
                }
            }
            Text(
                "Buttons, tabs, menus and headings are translated. Explanations and messages stay in English.",
                color = colors.textSecondary, fontSize = 11.sp
            )
        }
        DialogFooter { DialogCloseButton(onClick = onClose) }
    }
    picking?.let { target ->
        val initial = when (target) {
            Picking.Accent -> ui.customAccent ?: ui.accent.color
            Picking.Wallpaper -> ui.wallpaper ?: Wallpapers.first().second
        }
        ColorDialog(
            title = if (target == Picking.Accent) "Custom accent color" else "Custom wallpaper color",
            initial = initial,
            onPick = {
                if (target == Picking.Accent) actions.onCustomAccent(it) else actions.onWallpaper(it)
                picking = null
            },
            onDismiss = { picking = null }
        )
    }
}

@Composable
private fun LogoChoice(logo: AppLogo, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier
            .clip(RoundedCornerShape(12.dp))
            .border(1.5.dp, if (selected) colors.primary else Color.Transparent, RoundedCornerShape(12.dp))
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
            .padding(vertical = 8.dp)
            .then(if (LocalCompactRows.current) Modifier else Modifier.minimumInteractiveComponentSize()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        LogoImage(logo, Modifier.size(56.dp))
        Text(
            logo.label,
            color = if (selected) colors.primary else colors.textSecondary,
            fontSize = 11.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 5.dp)
        )
    }
}

private enum class Picking { Accent, Wallpaper }

/** The app's colors: Material's own inactive track is purple. */
@Composable
private fun sliderColors(): SliderColors {
    val colors = LocalELFTraceColors.current
    return SliderDefaults.colors(inactiveTrackColor = colors.border, activeTickColor = colors.surface)
}

@Composable
private fun Section(title: String) {
    val compact = LocalCompactRows.current
    Spacer(Modifier.height(if (compact) 8.dp else 14.dp))
    Eyebrow(title.uppercase())
    Spacer(Modifier.height(if (compact) 4.dp else 6.dp))
}

@Composable
private fun Swatches(content: @Composable RowScope.() -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        content = content
    )
}

@Composable
private fun Swatch(name: String, color: Color, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    // A 48 dp target around a 28 dp disc; the ring marks the choice.
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(touchTarget())
            .clip(CircleShape)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
            .semantics { contentDescription = name }
    ) {
        Box(
            Modifier
                .size(if (selected) 34.dp else 28.dp)
                .border(if (selected) 2.dp else 1.dp, if (selected) colors.textPrimary else colors.border, CircleShape)
                .padding(3.dp)
                .background(color, CircleShape)
        )
    }
}

@Composable
private fun Choice(
    label: String,
    selected: Boolean,
    family: androidx.compose.ui.text.font.FontFamily? = null,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = rowHeight(tall = 48.dp, compact = 36.dp))
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
    ) {
        Text(
            tr(label), color = colors.textPrimary, fontSize = 13.sp,
            fontFamily = family, modifier = Modifier.weight(1f)
        )
        RadioButton(selected = selected, onClick = null)
    }
}

/** "#RRGGBB" or "RRGGBB" as a color, or null while it is not one. */
internal fun parseHexColor(text: String): Color? {
    val digits = text.trim().removePrefix("#")
    if (digits.length != 6 || !digits.all { it.digitToIntOrNull(16) != null }) return null
    return Color(0xFF000000 or digits.toLong(16))
}

private fun hexOf(color: Color): String = "#%06X".format(0xFFFFFF and color.toArgb())

/** A color being chosen, as hue, saturation and brightness and as hex text. */
internal class ColorChoice(initial: Color) {
    var hue by mutableStateOf(0f)
        private set
    var saturation by mutableStateOf(0f)
        private set
    var brightness by mutableStateOf(0f)
        private set

    /** Kept as typed; the sliders follow once it is a whole color. */
    var hex by mutableStateOf(hexOf(initial))
        private set

    init {
        moveSliders(initial)
    }

    val color: Color
        get() = parseHexColor(hex) ?: Color.hsv(hue, saturation, brightness)

    fun slide(hue: Float = this.hue, saturation: Float = this.saturation, brightness: Float = this.brightness) {
        this.hue = hue
        this.saturation = saturation
        this.brightness = brightness
        hex = hexOf(Color.hsv(hue, saturation, brightness))
    }

    fun type(text: String) {
        hex = text.take(7)
        parseHexColor(hex)?.let(::moveSliders)
    }

    private fun moveSliders(color: Color) {
        val hsv = FloatArray(3)
        android.graphics.Color.colorToHSV(color.toArgb(), hsv)
        hue = hsv[0]
        saturation = hsv[1]
        brightness = hsv[2]
    }
}

@Composable
internal fun ColorDialog(title: String, initial: Color, onPick: (Color) -> Unit, onDismiss: () -> Unit) {
    val choice = remember { ColorChoice(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(tr(title), fontSize = 16.sp, fontWeight = FontWeight.SemiBold) },
        text = { ColorEditor(choice) },
        confirmButton = { TextButton(onClick = { onPick(choice.color) }) { Text(tr("Save")) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(tr("Cancel")) } }
    )
}

/** The dialog's sliders and hex field over a preview. */
@Composable
internal fun ColorEditor(choice: ColorChoice) {
    Column(Modifier.verticalScroll(rememberScrollState())) {
        Box(Modifier.fillMaxWidth().height(48.dp).background(choice.color, RoundedCornerShape(10.dp)))
        Spacer(Modifier.height(10.dp))
        Channel("Hue", choice.hue, 0f..360f) { choice.slide(hue = it) }
        Channel("Saturation", choice.saturation, 0f..1f) { choice.slide(saturation = it) }
        Channel("Brightness", choice.brightness, 0f..1f) { choice.slide(brightness = it) }
        OutlinedTextField(
            value = choice.hex,
            onValueChange = choice::type,
            label = { Text(tr("Hex color")) },
            isError = parseHexColor(choice.hex) == null,
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@Composable
private fun Channel(label: String, value: Float, range: ClosedFloatingPointRange<Float>, onChange: (Float) -> Unit) {
    Text(tr(label), color = LocalELFTraceColors.current.textPrimary, fontSize = 12.sp)
    Slider(
        value = value,
        onValueChange = onChange,
        valueRange = range,
        colors = sliderColors(),
        modifier = Modifier.semantics { contentDescription = label }
    )
}
