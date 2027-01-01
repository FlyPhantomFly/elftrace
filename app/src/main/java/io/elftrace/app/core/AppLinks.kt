package io.elftrace.app.core

import java.net.URI

/** A page of the guide in `docs/`. */
enum class GuideTopic(val page: String) {
    Contents("README.md"),
    Library("ELF_FILES.md"),
    Package("APK_AND_DEX.md"),
    Bundle("HERMES.md")
}

/**
 * Public web locations for the app. Docs and changelog links point at the
 * installed release's tag so they describe the build the user is running, not
 * whatever is on `main` today.
 */
object AppLinks {
    const val REPOSITORY = "https://github.com/FlyPhantomFly/elftrace"
    const val RELEASES = "$REPOSITORY/releases"
    const val ISSUES = "$REPOSITORY/issues"

    /** The "Reverse Engineering Discussion" group on Telegram. */
    const val TELEGRAM = "https://t.me/+WeB9czfzI54zNWY5"

    /** Only ordinary https addresses may be handed to a browser. */
    fun isHttps(url: String): Boolean {
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            return false
        }
        return uri.scheme == "https" && !uri.host.isNullOrEmpty()
    }

    fun tag(versionName: String): String {
        val version = versionName.trim().removePrefix("v")
        return "v$version"
    }

    fun documentation(versionName: String): String =
        "$REPOSITORY/blob/${tag(versionName)}/docs/README.md"

    /** The page of the installed release's guide about what is open; its contents when nothing is. */
    fun guide(versionName: String, topic: GuideTopic): String =
        "$REPOSITORY/blob/${tag(versionName)}/docs/${topic.page}"

    fun changelog(versionName: String): String =
        "$REPOSITORY/blob/${tag(versionName)}/CHANGELOG.md"
}
