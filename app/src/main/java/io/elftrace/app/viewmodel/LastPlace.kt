package io.elftrace.app.viewmodel

import android.content.Context
import androidx.core.content.edit

/** Where the user was when the app was last out of sight. */
data class LastPlace(
    val fileKey: String,
    val screen: Screen,
    val codeTab: Int,
    val analysisTab: Int,
    /** The function's name, to say what will open. */
    val name: String,
    val bundleFunction: Int? = null
)

/** Keeps [LastPlace] over the end of the process. */
class LastPlaceStore(context: Context) {
    private val prefs = context.getSharedPreferences("last_place", Context.MODE_PRIVATE)

    fun save(place: LastPlace) = prefs.edit {
        putString("file", place.fileKey)
        putString("screen", place.screen.route)
        putInt("code_tab", place.codeTab)
        putInt("analysis_tab", place.analysisTab)
        putString("name", place.name)
        putInt("function", place.bundleFunction ?: -1)
    }

    fun load(): LastPlace? {
        val file = prefs.getString("file", null)?.takeIf { it.isNotEmpty() } ?: return null
        val route = prefs.getString("screen", null)
        return LastPlace(
            fileKey = file,
            screen = listOf(Screen.Files, Screen.Code, Screen.Analysis, Screen.Plugins)
                .firstOrNull { it.route == route } ?: Screen.Files,
            codeTab = prefs.getInt("code_tab", 0).coerceIn(0, 3),
            analysisTab = prefs.getInt("analysis_tab", ANALYSIS_TAB_TOOLS),
            name = prefs.getString("name", null).orEmpty(),
            bundleFunction = prefs.getInt("function", -1).takeIf { it >= 0 }
        )
    }

    fun clear() = prefs.edit { clear() }
}
