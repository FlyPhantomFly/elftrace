package io.elftrace.app.ui.theme

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.core.content.edit

/** Language choices. English is the source language; Hindi is the second UI. */
enum class AppLanguage(val tag: String, val label: String, val nativeLabel: String) {
    English("en", "English", "English"),
    Hindi("hi", "Hindi", "हिन्दी");

    companion object {
        fun of(tag: String?): AppLanguage = entries.firstOrNull { it.tag == tag } ?: English
    }
}

/** The language of the navigation and settings labels. */
val LocalUiLanguage = compositionLocalOf { AppLanguage.English }

/** [key], the English text, in the chosen language. */
@Composable
fun tr(key: String): String = UiStrings.t(key, LocalUiLanguage.current)

/**
 * Short UI strings in each language. Keys are the English source text, so a
 * missing Hindi entry falls back to English instead of showing a key.
 * Long explanatory paragraphs stay English for now; these are the labels a
 * person navigates by.
 */
object UiStrings {
    private val hindi: Map<String, String> = mapOf(
        "Settings" to "सेटिंग्स",
        "Appearance" to "दिखावट",
        "General" to "सामान्य",
        "Updates" to "अपडेट",
        "Dark theme" to "गहरी थीम",
        "Theme default" to "थीम का रंग",
        "Choose" to "चुनें",
        "Remove" to "हटाएँ",
        "Code" to "कोड",
        "MCP Server" to "MCP सर्वर",
        "AI" to "AI",
        "About" to "परिचय",
        "Help" to "सहायता",
        "Preferences" to "प्राथमिकताएँ",
        "Connection" to "कनेक्शन",
        "Information" to "जानकारी",
        "Theme" to "थीम",
        "Dark" to "गहरा",
        "Light" to "हल्का",
        "AMOLED" to "AMOLED",
        "Auto" to "स्वचालित",
        "Accent colour" to "एक्सेंट रंग",
        "Custom colour" to "कस्टम रंग",
        "Pick from image" to "चित्र से चुनें",
        "Text size" to "पाठ का आकार",
        "Code font" to "कोड फ़ॉन्ट",
        "Custom font" to "कस्टम फ़ॉन्ट",
        "Language" to "भाषा",
        "Wallpaper colour" to "वॉलपेपर रंग",
        "Wallpaper" to "वॉलपेपर",
        "Syntax colours" to "सिंटैक्स रंग",
        "Editor behaviour" to "एडिटर व्यवहार",
        "Client presets" to "क्लाइंट प्रीसेट",
        "Protocol" to "प्रोटोकॉल",
        "Built with" to "इनके साथ बना",
        "Files" to "फ़ाइलें",
        "Analysis" to "विश्लेषण",
        "Plugins" to "प्लगइन",
        "Open" to "खोलें",
        "Apps" to "ऐप्स",
        "Search" to "खोजें",
        "Copy" to "कॉपी",
        "Cancel" to "रद्द करें",
        "Save" to "सहेजें",
        "Close" to "बंद करें",
        "Back" to "वापस",
        "Delete" to "हटाएँ",
        "All" to "सभी",
        "Functions" to "फ़ंक्शन",
        "JNI" to "JNI",
        "Strings" to "स्ट्रिंग्स",
        "Disasm" to "डिसअसेंबली",
        "Decompile" to "डीकंपाइल",
        "Flowchart" to "फ़्लोचार्ट",
        "Hex" to "हेक्स",
        "Run" to "चलाएँ",
        "Go To" to "यहाँ जाएँ",
        "Calls" to "कॉल्स",
        "Trace" to "ट्रेस",
        "Patch" to "पैच",
        "Undo" to "पूर्ववत करें",
        "Export" to "निर्यात",
        "Import" to "आयात",
        "Share" to "साझा करें",
        "Radar" to "रडार",
        "Emulate" to "अनुकरण",
        "Reset" to "रीसेट"
    )

    fun t(key: String, language: AppLanguage): String = when (language) {
        AppLanguage.English -> key
        AppLanguage.Hindi -> hindi[key] ?: key
    }
}

/**
 * Colours and fonts the user picked themselves: a custom accent (from a
 * palette, a hex value or an image pixel), a wallpaper tint for the page
 * background, and a custom code font loaded from a file on the phone.
 */
class CustomAppearance internal constructor(private val prefs: android.content.SharedPreferences) {
    var accent: Int? by androidx.compose.runtime.mutableStateOf(
        prefs.getInt(KEY_ACCENT, 0).takeIf { prefs.contains(KEY_ACCENT) }
    )
        private set
    var wallpaper: Int? by androidx.compose.runtime.mutableStateOf(
        prefs.getInt(KEY_WALLPAPER, 0).takeIf { prefs.contains(KEY_WALLPAPER) }
    )
        private set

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
        wallpaper = color?.toArgb()
        prefs.edit {
            if (wallpaper == null) remove(KEY_WALLPAPER) else putInt(KEY_WALLPAPER, wallpaper!!)
        }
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
    val wallpaperColor: Color? get() = wallpaper?.let { Color(it) }

    companion object {
        private const val PREFS = "custom_appearance"
        private const val KEY_ACCENT = "accent"
        private const val KEY_WALLPAPER = "wallpaper"
        private const val KEY_FONT_PATH = "font_path"
        private const val KEY_FONT_NAME = "font_name"

        fun load(context: Context): CustomAppearance =
            CustomAppearance(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE))
    }
}
