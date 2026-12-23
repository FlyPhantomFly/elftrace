package io.elftrace.app.core

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

/** An app on this device and the APK files it is made of. */
data class InstalledApp(
    val label: String,
    val pkg: String,
    val apkPaths: List<String>,
    /** It came with the device. */
    val system: Boolean = false
)

/**
 * Every installed app but this one, by name. Android shows them all only with
 * `QUERY_ALL_PACKAGES`; the APK files themselves are readable without it. Asks
 * the package manager for each name, so not on the main thread.
 */
fun installedApps(packages: PackageManager, own: String): List<InstalledApp> =
    packages.getInstalledApplications(0)
        .filter { it.packageName != own }
        .map { app ->
            InstalledApp(
                label = packages.getApplicationLabel(app).toString(),
                pkg = app.packageName,
                apkPaths = app.apkPaths(),
                system = app.flags and ApplicationInfo.FLAG_SYSTEM != 0
            )
        }
        .filter { it.apkPaths.isNotEmpty() }
        .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.label })

/** Where the files of [name] are now, or null when it is not installed. */
fun installedPaths(packages: PackageManager, name: String): List<String>? = try {
    packages.getApplicationInfo(name, 0).apkPaths().ifEmpty { null }
} catch (_: PackageManager.NameNotFoundException) {
    null
}

private fun ApplicationInfo.apkPaths() = listOfNotNull(sourceDir) + splitSourceDirs.orEmpty().filterNotNull()
