package io.elftrace.app.ui.theme

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.core.content.edit
import java.util.Locale

/** Language choices. English is the source language. */
enum class AppLanguage(val tag: String, val label: String, val nativeLabel: String) {
    English("en", "English", "English"),
    Hindi("hi", "Hindi", "हिन्दी"),
    Russian("ru", "Russian", "Русский");

    companion object {
        fun of(tag: String?): AppLanguage = entries.firstOrNull { it.tag == tag } ?: English
    }
}

/** The language of the labels. */
val LocalUiLanguage = compositionLocalOf { AppLanguage.English }

/** [key], the English text, in the chosen language. */
@Composable
fun tr(key: String): String = UiStrings.t(key, LocalUiLanguage.current)

/** [tr] for a label with values in it: [key] marks each with `%s`. */
@Composable
fun tr(key: String, vararg values: Any): String = tr(key).format(*values)

/**
 * Short UI strings in each language ([TRANSLATIONS]). Keys are the English
 * source text, so a missing entry falls back to English instead of showing a
 * key. Explanations and messages stay English; these are the labels a person
 * navigates by.
 */
object UiStrings {
    private val rows = TRANSLATIONS.associateBy { it.english }

    // A heading or button written in capitals uses the same row.
    private val capitals = TRANSLATIONS.associateBy { it.english.uppercase(Locale.ROOT) }

    fun t(key: String, language: AppLanguage): String {
        // "Name|action": what follows the bar only tells two uses of a word apart.
        rows[key]?.let { return if (language == AppLanguage.English) key.substringBefore('|') else it.into(language) }
        if (language == AppLanguage.English || key != key.uppercase(Locale.ROOT)) return key
        return capitals[key]?.into(language)?.uppercase(Locale.ROOT) ?: key
    }

    private fun Row.into(language: AppLanguage): String = when (language) {
        AppLanguage.English -> english
        AppLanguage.Hindi -> hindi
        AppLanguage.Russian -> russian
    }
}

/**
 * Colors and fonts the user picked themselves: a custom accent (from a
 * palette, a hex value or an image pixel), a wallpaper tint for the page
 * background, and a custom code font loaded from a file on the phone.
 */
class CustomAppearance internal constructor(private val prefs: android.content.SharedPreferences) {
    var accent: Int? by androidx.compose.runtime.mutableStateOf(
        prefs.getInt(KEY_ACCENT, 0).takeIf { prefs.contains(KEY_ACCENT) }
    )
        private set

    /** The chosen tint, [NO_TINT] for none, or null when the user has not chosen. */
    private var wallpaper: Int? by androidx.compose.runtime.mutableStateOf(
        prefs.getInt(KEY_WALLPAPER, 0).takeIf { prefs.contains(KEY_WALLPAPER) }
    )

    /** Absolute path of the imported font file, if any. */
    var fontPath: String? by androidx.compose.runtime.mutableStateOf(
        prefs.getString(KEY_FONT_PATH, null)
    )
        private set

    /** Display name of the imported font. */
    var fontName: String? by androidx.compose.runtime.mutableStateOf(
        prefs.getString(KEY_FONT_NAME, null)
    )
        private set

    fun setAccent(color: Color?) {
        accent = color?.toArgb()
        prefs.edit {
            if (accent == null) remove(KEY_ACCENT) else putInt(KEY_ACCENT, accent!!)
        }
    }

    fun setWallpaper(color: Color?) {
        val value = color?.toArgb() ?: NO_TINT
        wallpaper = value
        prefs.edit { putInt(KEY_WALLPAPER, value) }
    }

    fun setFont(path: String?, name: String?) {
        fontPath = path
        fontName = name
        prefs.edit {
            if (path == null) remove(KEY_FONT_PATH) else putString(KEY_FONT_PATH, path)
            if (name == null) remove(KEY_FONT_NAME) else putString(KEY_FONT_NAME, name)
        }
    }

    val accentColor: Color? get() = accent?.let { Color(it) }

    /**
     * The page tint in [mode]. Until the user chooses, it is blue, except where
     * the page is the point of the theme: black in AMOLED, night blue in Phantom.
     */
    fun wallpaperFor(mode: ThemeMode): Color? = when (wallpaper) {
        null -> StartingWallpaper.takeUnless { mode == ThemeMode.Amoled || mode == ThemeMode.Phantom }
        NO_TINT -> null
        else -> Color(wallpaper!!)
    }

    companion object {
        private const val PREFS = "custom_appearance"
        private const val KEY_ACCENT = "accent"
        private const val KEY_WALLPAPER = "wallpaper"
        private const val NO_TINT = 0
        val StartingWallpaper = Color(0xFF2563EB)
        private const val KEY_FONT_PATH = "font_path"
        private const val KEY_FONT_NAME = "font_name"

        fun load(context: Context): CustomAppearance =
            CustomAppearance(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE))
    }
}
