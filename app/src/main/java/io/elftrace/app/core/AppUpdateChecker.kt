package io.elftrace.app.core

import com.google.gson.JsonParser
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/** The update check could not be completed, with a message fit for the UI. */
class UpdateCheckException(
    message: String,
    val status: Int? = null,
    cause: Throwable? = null
) : Exception(message, cause)

/** What GitHub's latest-release endpoint told us that the app needs. */
data class ReleaseInfo(
    val tag: String,
    val version: String,
    val name: String,
    val htmlUrl: String
)

/**
 * Asks GitHub Releases for the latest version. Nothing runs until the user
 * taps Check for updates in Settings, and the request carries no data beyond
 * the HTTP headers GitHub requires.
 */
object AppUpdateChecker {
    const val API_URL = "https://api.github.com/repos/FlyPhantomFly/elftrace/releases/latest"

    private const val MAX_BODY_BYTES = 512 * 1024
    private const val TIMEOUT_MS = 10_000
    private val VERSION = Regex("""^\d+\.\d+\.\d+$""")

    /**
     * Fetches and parses the latest release. [url] and [openConnection] are
     * parameters so tests can point the client at a local server.
     */
    fun fetchLatestRelease(
        currentVersion: String,
        url: String = API_URL,
        onConnection: (HttpURLConnection) -> Unit = {},
        openConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
    ): ReleaseInfo {
        val connection = try {
            openConnection(URL(url))
        } catch (e: IOException) {
            throw UpdateCheckException("Could not reach GitHub", cause = e)
        }
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.instanceFollowRedirects = true
            connection.useCaches = false
            connection.setRequestProperty("Accept", "application/vnd.github+json")
            connection.setRequestProperty("User-Agent", "ELFTrace/$currentVersion")
            connection.setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
            onConnection(connection)

            val status = connection.responseCode
            if (status != HttpURLConnection.HTTP_OK) {
                throw UpdateCheckException(
                    when (status) {
                        HttpURLConnection.HTTP_NOT_FOUND -> "No release found on GitHub"
                        403, 429 -> "GitHub rate limit reached"
                        else -> "GitHub returned HTTP $status"
                    },
                    status = status
                )
            }
            val body = connection.inputStream.use(::readBody)
            return parseLatestRelease(body)
        } catch (e: UpdateCheckException) {
            throw e
        } catch (e: IOException) {
            throw UpdateCheckException("Could not reach GitHub", cause = e)
        } finally {
            try {
                connection.disconnect()
            } catch (_: Exception) {
                // Closing a failed connection must not hide the check's own error.
            }
        }
    }

    /** Parses the `releases/latest` reply; rejects anything that is not our release. */
    fun parseLatestRelease(json: String): ReleaseInfo {
        val root = try {
            JsonParser.parseString(json)
        } catch (e: Exception) {
            throw UpdateCheckException("GitHub returned an unexpected reply", cause = e)
        }
        if (!root.isJsonObject) {
            throw UpdateCheckException("GitHub returned an unexpected reply")
        }
        val obj = root.asJsonObject
        fun string(name: String): String? =
            obj.get(name)
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                ?.asString
                ?.trim()
                ?.takeIf { it.isNotEmpty() }

        val tag = string("tag_name")
            ?: throw UpdateCheckException("GitHub returned an unexpected reply")
        val version = versionOfTag(tag)
            ?: throw UpdateCheckException("GitHub returned an unexpected release tag")
        val url = string("html_url")
            ?: throw UpdateCheckException("GitHub returned an unexpected reply")
        if (!url.startsWith("$REPO_RELEASES_PREFIX/")) {
            throw UpdateCheckException("GitHub returned an unexpected release link")
        }
        val name = string("name") ?: "ELFTrace $version"
        return ReleaseInfo(tag = tag, version = version, name = name, htmlUrl = url)
    }

    /** The `x.y.z` of a release tag such as `v3.6.4`; null for anything else. */
    fun versionOfTag(tag: String): String? = normalizeVersion(tag)

    /** True only when both versions are `x.y.z` and [latest] is strictly newer. */
    fun isNewerVersion(latest: String, current: String): Boolean {
        val newer = parseVersion(latest) ?: return false
        val installed = parseVersion(current) ?: return false
        for (index in 0 until maxOf(newer.size, installed.size)) {
            val a = newer.getOrElse(index) { 0 }
            val b = installed.getOrElse(index) { 0 }
            if (a != b) return a > b
        }
        return false
    }

    private fun normalizeVersion(version: String): String? {
        val text = version.trim().removePrefix("v")
        if (!VERSION.matches(text)) return null
        if (text.split('.').any { it.toIntOrNull() == null }) return null
        return text
    }

    private fun parseVersion(version: String): List<Int>? =
        normalizeVersion(version)?.split('.')?.map { it.toInt() }

    private fun readBody(input: InputStream): String {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8 * 1024)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (out.size() + count > MAX_BODY_BYTES) {
                throw UpdateCheckException("GitHub returned a reply that was too large")
            }
            out.write(buffer, 0, count)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    private const val REPO_RELEASES_PREFIX = "https://github.com/FlyPhantomFly/elftrace/releases"
}
