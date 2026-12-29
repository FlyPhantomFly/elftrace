package io.elftrace.app.core

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import androidx.annotation.DrawableRes
import androidx.core.content.edit
import io.elftrace.app.R

/**
 * The logos to choose from. Each has an entry of its own in the manifest, and the
 * launcher shows the one that is switched on. The first keeps the name the launcher
 * entry has always had, so a shortcut the user placed survives an update.
 */
enum class AppLogo(
    val label: String,
    val entry: String,
    @DrawableRes val background: Int,
    @DrawableRes val foreground: Int
) {
    EGhost("E Ghost", ".MainActivity", R.drawable.logo_back_night, R.drawable.logo_e_ghost),
    NightShell("Night Shell", ".LogoNightShell", R.drawable.logo_back_stars, R.drawable.logo_night_shell),
    Caped("Caped", ".LogoCaped", R.drawable.logo_back_dusk, R.drawable.logo_caped),
    HexGhost("Hex Ghost", ".LogoHexGhost", R.drawable.logo_back_night, R.drawable.logo_hex_ghost),
    Hood("Hood", ".LogoHood", R.drawable.logo_back_night, R.drawable.logo_hood),
    NightFlight("Night Flight", ".LogoNightFlight", R.drawable.logo_back_peaks, R.drawable.logo_night_flight),
    TraceGhost("Trace Ghost", ".LogoTraceGhost", R.drawable.logo_back_night, R.drawable.logo_trace_ghost),
    PromptPhantom("Prompt Phantom", ".LogoPromptPhantom", R.drawable.logo_back_night, R.drawable.logo_prompt_phantom),
    Classic("Classic", ".LogoClassic", R.drawable.ic_launcher_background, R.drawable.ic_launcher_foreground);

    companion object {
        private const val PREFS = "appearance"
        private const val KEY = "logo"
        private const val NAMESPACE = "io.elftrace.app"

        fun chosen(context: Context): AppLogo {
            val name = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null)
            return entries.firstOrNull { it.name == name } ?: EGhost
        }

        fun choose(context: Context, logo: AppLogo) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit { putString(KEY, logo.name) }
            apply(context, logo)
        }

        /**
         * Makes the launcher show the chosen logo. Called at every start too: a
         * backup may have brought the choice to a phone whose launcher entry is
         * still the first one. The new entry comes first, so there is never none.
         */
        fun apply(context: Context, logo: AppLogo = chosen(context)) {
            (listOf(logo) + (entries - logo)).forEach { entry -> set(context, entry, entry == logo) }
        }

        private fun set(context: Context, logo: AppLogo, on: Boolean) {
            val packages = context.packageManager
            val component = ComponentName(context.packageName, NAMESPACE + logo.entry)
            val byDefault = logo == EGhost
            val now = when (packages.getComponentEnabledSetting(component)) {
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED -> true
                PackageManager.COMPONENT_ENABLED_STATE_DEFAULT -> byDefault
                else -> false
            }
            if (now == on) return
            packages.setComponentEnabledSetting(
                component,
                if (on) {
                    PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                } else {
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                },
                PackageManager.DONT_KILL_APP
            )
        }
    }
}
