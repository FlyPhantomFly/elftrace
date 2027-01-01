package io.elftrace.app.ui.theme

import android.content.Context
import android.content.SharedPreferences
import android.graphics.Typeface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.core.content.edit
import java.io.File

/** Theme choice; Auto follows the system's day/night setting. */
enum class ThemeMode { Dark, Light, Amoled, Auto, Phantom }

/** Accent choices; the color itself comes from [AccentPreset.color]. */
enum class AccentPreset(val label: String, val color: Color) {
    Teal("Teal", Color(0xFF2CA1B6)),
    Blue("Blue", Color(0xFF3B82F6)),
    Purple("Purple", Color(0xFF8B5CF6)),
    Green("Green", Color(0xFF22C55E)),
    Orange("Orange", Color(0xFFF97316)),
    Pink("Pink", Color(0xFFEC4899)),
    Red("Red", Color(0xFFEF4444));

    companion object {
        /** The accent until the user picks one. Phantom has an accent of its own, which Teal stands for. */
        fun startingFor(mode: ThemeMode): AccentPreset = if (mode == ThemeMode.Phantom) Teal else Green
    }
}

/**
 * A font file the platform ships, or null where it has none. Some makers' builds
 * draw their own system font when an app names `monospace`, `serif` or
 * `cursive`; a typeface made from the file is drawn as it is.
 */
internal fun platformTypeface(file: String): Typeface? = File("/system/fonts", file)
    .takeIf { it.canRead() }
    ?.let { runCatching { Typeface.createFromFile(it) }.getOrNull() }

/**
 * A family made from font files, or null when [regular] cannot be read. Compose
 * draws bold for a file that has none, which it does not do for a ready-made
 * typeface.
 */
internal fun fileFontFamily(regular: File, bold: File? = null): FontFamily? {
    if (!regular.canRead()) return null
    val heavy = bold?.takeIf { it.canRead() }?.let { Font(it, FontWeight.Bold) }
    return FontFamily(listOfNotNull(Font(regular), heavy))
}

private fun platformFont(regular: String, fallback: FontFamily, bold: String? = null): FontFamily =
    fileFontFamily(File("/system/fonts", regular), bold?.let { File("/system/fonts", it) }) ?: fallback

/**
 * The code fonts offered in Appearance. Only families the platform ships are
 * listed: a bundled font would add megabytes to the APK for a cosmetic choice.
 */
enum class CodeFont(val label: String, val family: FontFamily) {
    Mono("Monospace", platformFont("DroidSansMono.ttf", FontFamily.Monospace)),
    Sans("Sans", FontFamily.SansSerif),
    Serif("Serif", platformFont("NotoSerif-Regular.ttf", FontFamily.Serif, "NotoSerif-Bold.ttf")),
    Cursive("Cursive", platformFont("DancingScript-Regular.ttf", FontFamily.Cursive))
}

/**
 * User appearance settings, persisted in one SharedPreferences file.
 *
 * This is the single source of truth the theme reads: the settings screen
 * writes it and [ELFTraceTheme] renders from it. Text scale is applied at the composition root (via LocalDensity),
 * so every screen follows it without each one knowing about the setting.
 */
class AppearanceState internal constructor(private val prefs: SharedPreferences) {
    var mode: ThemeMode by mutableStateOf(themeMode(prefs.getString(KEY_MODE, null)))
        private set
    private var chosenAccent: AccentPreset? by mutableStateOf(
        prefs.getString(KEY_ACCENT, null)?.let { name -> AccentPreset.entries.firstOrNull { it.name == name } }
    )

    /** The user's accent, else the one the theme starts with. */
    val accent: AccentPreset get() = chosenAccent ?: AccentPreset.startingFor(mode)

    /** Multiplier over the system font scale, clamped to a readable range. */
    var textScale: Float by mutableStateOf(
        prefs.getFloat(KEY_TEXT_SCALE, 1f).coerceIn(MIN_TEXT_SCALE, MAX_TEXT_SCALE)
    )
        private set
    var codeFont: CodeFont by mutableStateOf(
        runCatching { CodeFont.valueOf(prefs.getString(KEY_CODE_FONT, null) ?: "") }
            .getOrDefault(CodeFont.Mono)
    )
        private set

    /** Shorter rows and tighter margins, for lists that show many items. */
    var compactRows: Boolean by mutableStateOf(prefs.getBoolean(KEY_COMPACT_ROWS, false))
        private set

    /** The dark theme to go back to when the light one is switched off. */
    val darkChoice: ThemeMode
        get() = themeMode(prefs.getString(KEY_LAST_DARK, null))

    fun updateMode(value: ThemeMode) {
        mode = value
        persist(KEY_MODE, value.name)
        if (value != ThemeMode.Light && value != ThemeMode.Auto) persist(KEY_LAST_DARK, value.name)
    }

    fun updateAccent(value: AccentPreset) {
        chosenAccent = value
        persist(KEY_ACCENT, value.name)
    }

    fun updateTextScale(value: Float) {
        textScale = value.coerceIn(MIN_TEXT_SCALE, MAX_TEXT_SCALE)
        persist(KEY_TEXT_SCALE, textScale)
    }

    fun updateCodeFont(value: CodeFont) {
        codeFont = value
        persist(KEY_CODE_FONT, value.name)
    }

    fun updateCompactRows(value: Boolean) {
        compactRows = value
        prefs.edit { putBoolean(KEY_COMPACT_ROWS, value) }
    }

    /**
     * Font scale for one screen: the system scale times the user's text size.
     * Applied locally by a screen (a list dialog, the code tabs) so it follows
     * the setting without forcing every bottom sheet to rescale too.
     */
    fun fontScale(systemScale: Float): Float =
        (systemScale * textScale).coerceIn(0.5f, 3f)

    fun isDark(systemDark: Boolean): Boolean = when (mode) {
        ThemeMode.Dark, ThemeMode.Amoled, ThemeMode.Phantom -> true
        ThemeMode.Light -> false
        ThemeMode.Auto -> systemDark
    }

    private fun persist(key: String, value: String) = prefs.edit { putString(key, value) }
    private fun persist(key: String, value: Float) = prefs.edit { putFloat(key, value) }

    companion object {
        const val MIN_TEXT_SCALE = 0.8f
        const val MAX_TEXT_SCALE = 1.5f
        private const val PREFS = "appearance"
        private const val KEY_MODE = "theme_mode"
        private const val KEY_ACCENT = "accent"
        private const val KEY_TEXT_SCALE = "text_scale"
        private const val KEY_CODE_FONT = "code_font"
        private const val KEY_LAST_DARK = "last_dark"
        private const val KEY_COMPACT_ROWS = "compact_rows"

        private fun themeMode(name: String?): ThemeMode =
            ThemeMode.entries.firstOrNull { it.name == name } ?: ThemeMode.Dark

        /**
         * [legacyDark] is the Dark theme switch of earlier releases, or null if
         * it was never used; it becomes the theme until one is chosen here.
         */
        fun load(context: Context, legacyDark: Boolean? = null): AppearanceState {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            if (legacyDark != null && !prefs.contains(KEY_MODE)) {
                val mode = if (legacyDark) ThemeMode.Dark else ThemeMode.Light
                prefs.edit { putString(KEY_MODE, mode.name) }
            }
            return AppearanceState(prefs)
        }
    }
}
