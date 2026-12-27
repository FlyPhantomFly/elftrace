package io.elftrace.app.core

import com.android.apksig.ApkVerifier
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate

/** Downloading or checking an update failed, with a message fit for the UI. */
class UpdateDownloadException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Downloads the release APK and proves it before Android sees it:
 *
 * 1. its SHA-256 must match both the release's `SHA256SUMS` and the digest
 *    GitHub lists for the asset (when it lists one), so a cut-off or altered
 *    transfer is never installed;
 * 2. it must be signed by the same certificate as the installed app, which
 *    is what proves it was built by the same people. Android refuses an
 *    update with another signer anyway; checking first gives a clear message
 *    instead of the installer's.
 */
object UpdateDownload {
    /** Updates are downloaded here and removed once installed or replaced. */
    const val DIRECTORY = "updates"

    /** Releases are about 16 MB; refuse anything absurd before filling the disk. */
    const val MAX_APK_BYTES = 256L * 1024 * 1024
    private const val MAX_CHECKSUMS_BYTES = 64 * 1024
    private const val TIMEOUT_MS = 20_000
    private val SHA256_HEX = Regex("^[0-9a-fA-F]{64}$")

    fun directory(cacheDir: File): File = File(cacheDir, DIRECTORY)

    /** Removes downloads from earlier runs; a finished install leaves its file behind. */
    fun clear(cacheDir: File) {
        directory(cacheDir).deleteRecursively()
    }

    /**
     * Reads `SHA256SUMS` (`<hex>  <name>` per line, as `sha256sum` writes it,
     * with an optional `*` before binary names) into name → lower-case hex.
     */
    fun parseChecksums(text: String): Map<String, String> {
        val sums = LinkedHashMap<String, String>()
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"), limit = 2)
            if (parts.size != 2 || !SHA256_HEX.matches(parts[0])) continue
            val name = parts[1].trim().removePrefix("*")
            if (name.isNotEmpty()) sums[name] = parts[0].lowercase()
        }
        return sums
    }

    /**
     * The hash the APK must have: from `SHA256SUMS`, and equal to GitHub's own
     * digest when the asset has one. Two sources that disagree mean neither
     * can be trusted.
     */
    fun expectedHash(release: ReleaseInfo, checksums: String): String {
        val apk = release.apk ?: throw UpdateDownloadException("This release has no APK to install")
        val listed = parseChecksums(checksums)[apk.name]
            ?: throw UpdateDownloadException("SHA256SUMS does not list ${apk.name}")
        if (apk.sha256 != null && apk.sha256 != listed) {
            throw UpdateDownloadException("SHA256SUMS and GitHub disagree about ${apk.name}")
        }
        return listed
    }

    /** Fetches `SHA256SUMS`, which is a few hundred bytes. */
    fun fetchChecksums(
        asset: ReleaseAsset,
        userAgent: String,
        onConnection: (HttpURLConnection) -> Unit = {},
        openConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
    ): String = request(asset.url, userAgent, onConnection, openConnection) { connection ->
        connection.inputStream.use { input ->
            val out = ByteArrayOutputStream()
            copy(input, MAX_CHECKSUMS_BYTES.toLong(), { throw UpdateDownloadException("SHA256SUMS is too large") }) {
                    buffer, count ->
                out.write(buffer, 0, count)
            }
            out.toString(Charsets.UTF_8.name())
        }
    }

    /**
     * Downloads [asset] to [target] and returns the SHA-256 of what arrived.
     * It stops at [MAX_APK_BYTES] or at more bytes than GitHub announced, and
     * [onProgress] gets the bytes so far and the expected total.
     */
    fun downloadApk(
        asset: ReleaseAsset,
        target: File,
        userAgent: String,
        onProgress: (received: Long, total: Long) -> Unit = { _, _ -> },
        onConnection: (HttpURLConnection) -> Unit = {},
        openConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
    ): String {
        if (asset.size > MAX_APK_BYTES) throw UpdateDownloadException("The APK is too large to download")
        target.parentFile?.mkdirs()
        val digest = MessageDigest.getInstance("SHA-256")
        var received = 0L
        try {
            request(asset.url, userAgent, onConnection, openConnection) { connection ->
                connection.inputStream.use { input ->
                    target.outputStream().use { out ->
                        copy(input, asset.size, { throw UpdateDownloadException("The download is larger than announced") }) {
                                buffer, count ->
                            out.write(buffer, 0, count)
                            digest.update(buffer, 0, count)
                            received += count
                            onProgress(received, asset.size)
                        }
                    }
                }
            }
        } catch (e: Throwable) {
            target.delete()
            throw e
        }
        if (received != asset.size) {
            target.delete()
            throw UpdateDownloadException("The download stopped early")
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    /** The certificates that signed [apk], after apksig has checked every signature in it. */
    fun signers(apk: File): List<X509Certificate> {
        val result = try {
            ApkVerifier.Builder(apk).build().verify()
        } catch (e: Exception) {
            throw UpdateDownloadException("The download is not a valid APK", e)
        }
        if (!result.isVerified) throw UpdateDownloadException("The APK's signature is not valid")
        return result.signerCertificates
    }

    /**
     * True when one of the [downloaded] signers is a certificate the installed
     * app is or was signed with ([installed] may hold a rotated key's history).
     */
    fun sameSigner(downloaded: List<ByteArray>, installed: List<ByteArray>): Boolean =
        downloaded.any { cert -> installed.any { it.contentEquals(cert) } }

    private fun <T> request(
        url: String,
        userAgent: String,
        onConnection: (HttpURLConnection) -> Unit,
        openConnection: (URL) -> HttpURLConnection,
        read: (HttpURLConnection) -> T
    ): T {
        if (!AppLinks.isHttps(url)) throw UpdateDownloadException("The download link is not https")
        val connection = try {
            openConnection(URL(url))
        } catch (e: IOException) {
            throw UpdateDownloadException("Could not reach GitHub", e)
        }
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            // GitHub sends release files from another https host.
            connection.instanceFollowRedirects = true
            connection.useCaches = false
            connection.setRequestProperty("Accept", "application/octet-stream")
            connection.setRequestProperty("User-Agent", userAgent)
            onConnection(connection)
            val opened = connection.url.protocol
            val status = connection.responseCode
            if (status != HttpURLConnection.HTTP_OK) {
                throw UpdateDownloadException(
                    when (status) {
                        HttpURLConnection.HTTP_NOT_FOUND -> "GitHub no longer has this file"
                        403, 429 -> "GitHub rate limit reached"
                        else -> "GitHub returned HTTP $status"
                    }
                )
            }
            // A redirect to plain http would drop the transport's protection.
            // Android does not follow one anyway; this holds if that changes.
            if (connection.url.protocol != opened) {
                throw UpdateDownloadException("The download was redirected away from https")
            }
            return read(connection)
        } catch (e: UpdateDownloadException) {
            throw e
        } catch (e: IOException) {
            throw UpdateDownloadException("The download failed", e)
        } finally {
            try {
                connection.disconnect()
            } catch (_: Exception) {
                // The download's own result matters more than a failed close.
            }
        }
    }

    private inline fun copy(
        input: InputStream,
        limit: Long,
        tooLarge: () -> Nothing,
        write: (ByteArray, Int) -> Unit
    ) {
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            total += count
            if (total > limit) tooLarge()
            write(buffer, count)
        }
    }
}
